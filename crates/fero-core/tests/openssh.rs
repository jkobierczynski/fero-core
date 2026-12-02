// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Integration tests against a real OpenSSH server (see `support`).

mod support;

use std::sync::Arc;
use std::time::Duration;

use fero_core::Error;
use fero_core::hostkeys::{KnownHostsStore, RejectUnknown};
use fero_core::ssh::{
    AlgorithmPolicy, AuthMethod, AuthResult, ChannelEvent, ChannelOptions, PtyRequest, Session,
};
use fero_core::term::{Terminal, TerminalSettings};
use fero_core::traits::{MemoryStorage, Storage, StorageKey};
use support::{CountingPolicy, HostCert, Sshd, SshdOptions, TcpConnector, block_on};

fn known_hosts_text(s: &MemoryStorage) -> String {
    String::from_utf8(s.read(&StorageKey::KnownHosts).unwrap().unwrap_or_default()).unwrap()
}

#[test]
fn exec_with_key_collects_output_and_status() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let s = sshd.connect_authenticated().await;
        let n = s.negotiated().expect("negotiated algorithms");
        assert!(
            [
                "mlkem768x25519-sha256",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org"
            ]
            .contains(&n.kex.as_str()),
            "{n:?}"
        );
        assert_eq!(n.host_key, "ssh-ed25519");
        let key = s.host_key().expect("the accepted host key");
        let wanted = russh::keys::PublicKey::from_openssh(&sshd.host_pub).unwrap();
        assert_eq!(key.key_data(), wanted.key_data());
        assert!(
            [
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-gcm@openssh.com"
            ]
            .contains(&n.cipher.as_str()),
            "{n:?}"
        );
        eprintln!("negotiated: {n:?}");
        let shell = s
            .exec("echo \"shell=$0 SHELL=$SHELL\"; uname -a")
            .await
            .unwrap();
        eprintln!(
            "remote shell: {:?} / {:?} / {:?}",
            String::from_utf8_lossy(&shell.stdout),
            String::from_utf8_lossy(&shell.stderr),
            shell.exit_status
        );
        let out = s.exec("echo hello; echo oops >&2; exit 3").await.unwrap();
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(stdout.trim_end(), "hello", "stderr: {stderr:?}, {out:?}");
        assert_eq!(stderr.trim_end(), "oops");
        assert_eq!(out.exit_status, Some(3));
        s.disconnect().await.unwrap();
    });
}

#[test]
fn unknown_host_key_rejected_is_not_recorded() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let storage = Arc::new(MemoryStorage::new());
        let err = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(storage.clone()),
            Arc::new(RejectUnknown),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::HostKeyNotAccepted { .. }), "{err}");
        assert_eq!(known_hosts_text(&storage), "");
    });
}

#[test]
fn accepted_unknown_host_key_is_recorded_and_then_known() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let storage = Arc::new(MemoryStorage::new());
        let policy = Arc::new(CountingPolicy::new(true));
        let s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(storage.clone()).hash_new_entries(false),
            policy.clone(),
        )
        .await
        .unwrap();
        s.disconnect().await.unwrap();
        assert_eq!(policy.asked(), 1);
        let text = known_hosts_text(&storage);
        let key_b64 = sshd.host_pub.split_whitespace().nth(1).unwrap();
        assert!(
            text.starts_with(&format!("[127.0.0.1]:{} ssh-ed25519 {key_b64}", sshd.port)),
            "{text}"
        );

        // Second time: known, so even a rejecting policy connects.
        let s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(storage.clone()),
            Arc::new(RejectUnknown),
        )
        .await
        .unwrap();
        s.disconnect().await.unwrap();
    });
}

#[test]
fn changed_host_key_is_blocked_without_asking() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let storage = Arc::new(MemoryStorage::new());
        storage
            .write(
                &StorageKey::KnownHosts,
                format!(
                    "[127.0.0.1]:{} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAuH1Ylu6K96R40HMv0swGT1kHvvAvKlsI3jcV6AbxLA\n",
                    sshd.port
                )
                .as_bytes(),
            )
            .unwrap();
        let policy = Arc::new(CountingPolicy::new(true));
        let err = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(storage.clone()),
            policy.clone(),
        )
        .await
        .unwrap_err();
        match &err {
            Error::HostKeyChanged {
                host,
                presented,
                expected,
            } => {
                assert_eq!(host, &format!("[127.0.0.1]:{}", sshd.port));
                assert!(presented.starts_with("SHA256:"));
                assert_eq!(
                    expected,
                    &["SHA256:/FqNx4tww3M2Ha2Ug3s9Y0d1kk8/6Q4Qi9xYYmLwMHs"]
                );
            }
            other => panic!("expected HostKeyChanged, got {other}"),
        }
        assert_eq!(
            policy.asked(),
            0,
            "policy must not be asked for a changed key"
        );
    });
}

#[test]
fn revoked_host_key_is_blocked() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let storage = sshd.trusted_storage();
        let mut data = storage.read(&StorageKey::KnownHosts).unwrap().unwrap();
        data.extend_from_slice(format!("@revoked * {}\n", sshd.host_pub).as_bytes());
        storage.write(&StorageKey::KnownHosts, &data).unwrap();
        let err = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(storage),
            Arc::new(CountingPolicy::new(true)),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::HostKeyRevoked { .. }), "{err}");
    });
}

#[test]
fn wrong_key_is_refused() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    let other = support::keygen(&sshd.sshd, &sshd.dir.0, "other", "ed25519");
    block_on(async {
        let mut s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(sshd.trusted_storage()),
            Arc::new(RejectUnknown),
        )
        .await
        .unwrap();
        let key = fero_core::ssh::decode_private_key(&support::read(&other), None).unwrap();
        match s.authenticate_key(Arc::new(key)).await.unwrap() {
            AuthResult::Failure {
                remaining_methods, ..
            } => assert!(remaining_methods.contains(&AuthMethod::PublicKey)),
            AuthResult::Success => panic!("unexpected success"),
        }
    });
}

#[test]
fn encrypted_key_is_inspected_then_used_with_its_passphrase() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    // An encrypted copy of the authorised key (test-only passphrase).
    let enc = sshd.dir.0.join("user_enc");
    std::fs::copy(&sshd.user_key_path, &enc).unwrap();
    let keygen = support::tool(&sshd.sshd, "ssh-keygen");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(&keygen)
            .args(args)
            .arg(&enc)
            .env("SSH_ASKPASS_REQUIRE", "never")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(out.status.success(), "ssh-keygen {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    run(&["-q", "-p", "-P", "", "-N", "test passphrase", "-f"]);
    let expected_fp = run(&["-l", "-f"])
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();

    let text = support::read(&enc);
    let info = fero_core::ssh::inspect_private_key(&text).unwrap();
    assert!(info.encrypted);
    assert_eq!(info.fingerprint.as_deref(), Some(expected_fp.as_str()));
    assert_eq!(info.algorithm.as_deref(), Some("ssh-ed25519"));
    let plain = fero_core::ssh::inspect_private_key(&support::read(&sshd.user_key_path)).unwrap();
    assert!(!plain.encrypted);
    assert_eq!(plain.fingerprint, info.fingerprint);
    assert!(fero_core::ssh::inspect_private_key("not a key").is_err());

    let wrong = zeroize::Zeroizing::new("wrong".to_owned());
    assert!(fero_core::ssh::decode_private_key(&text, None).is_err());
    assert!(fero_core::ssh::decode_private_key(&text, Some(&wrong)).is_err());
    let right = zeroize::Zeroizing::new("test passphrase".to_owned());
    let key = fero_core::ssh::decode_private_key(&text, Some(&right)).unwrap();
    block_on(async {
        let mut s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(sshd.trusted_storage()),
            Arc::new(RejectUnknown),
        )
        .await
        .unwrap();
        assert!(
            s.authenticate_key(Arc::new(key))
                .await
                .unwrap()
                .is_success()
        );
    });
}

/// Read channel output into `term` until `pred(screen)` holds.
async fn read_until(
    ch: &mut fero_core::ssh::Channel,
    term: &mut Terminal,
    pred: impl Fn(&[String]) -> bool,
) {
    let res = tokio::time::timeout(Duration::from_secs(20), async {
        while !pred(&term.screen_lines()) {
            match ch.next_event().await {
                Some(ChannelEvent::Data(d)) => {
                    term.advance(&d);
                    let resp = term.take_responses();
                    if !resp.is_empty() {
                        ch.write(&resp).await.unwrap();
                    }
                }
                Some(_) => {}
                None => break,
            }
        }
    })
    .await;
    assert!(
        res.is_ok() && pred(&term.screen_lines()),
        "timed out; screen:\n{}",
        term.screen_text()
    );
}

#[test]
fn pty_shell_reports_size_and_follows_window_change() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let s = sshd.connect_authenticated().await;
        let mut ch = s.open_shell(&PtyRequest::new(80, 24)).await.unwrap();
        let mut term = Terminal::new(80, 24, TerminalSettings::default());

        ch.write(b"stty size; echo MARK1\n").await.unwrap();
        read_until(&mut ch, &mut term, |l| l.iter().any(|x| x == "MARK1")).await;
        assert!(
            term.screen_lines().iter().any(|x| x == "24 80"),
            "{}",
            term.screen_text()
        );

        ch.resize(100, 30, 0, 0).await.unwrap();
        term.resize(100, 30);
        ch.write(b"stty size; echo MARK2\n").await.unwrap();
        read_until(&mut ch, &mut term, |l| l.iter().any(|x| x == "MARK2")).await;
        assert!(
            term.screen_lines().iter().any(|x| x == "30 100"),
            "{}",
            term.screen_text()
        );

        ch.write(b"exit\n").await.unwrap();
        let mut status = None;
        while let Some(ev) = ch.next_event().await {
            if let ChannelEvent::ExitStatus(c) = ev {
                status = Some(c);
            }
        }
        assert_eq!(status, Some(0));
    });
}

#[test]
fn exec_with_pty_renders_colours_into_the_grid() {
    use fero_core::term::alacritty_terminal::index::{Column, Line};
    use fero_core::term::alacritty_terminal::vte::ansi::{Color, NamedColor};

    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let s = sshd.connect_authenticated().await;
        // Run the commands from a script so the exec command is one word:
        // Win32-OpenSSH (the Windows test server) passes a PTY exec command
        // to `bash -c` unquoted, so only its first word would run.
        let script = sshd.dir.0.join("colours.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '\\033[31mred\\033[0m \\033[38;2;10;20;30mtrue\\033[0m\\n'\nuname -a\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let command = support::cfg_path(&script);
        let mut ch = s
            .open_exec(&command, Some(&PtyRequest::new(120, 10)))
            .await
            .unwrap();
        let mut term = Terminal::new(120, 10, TerminalSettings::default());
        let mut raw = Vec::new();
        let mut status = None;
        while let Some(ev) = ch.next_event().await {
            match ev {
                ChannelEvent::Data(d) => {
                    raw.extend_from_slice(&d);
                    term.advance(&d);
                }
                ChannelEvent::ExitStatus(c) => status = Some(c),
                _ => {}
            }
        }
        let context = format!(
            "screen:\n{}\nraw: {:?}",
            term.screen_text(),
            String::from_utf8_lossy(&raw)
        );
        assert_eq!(status, Some(0), "{context}");
        // Windows' ConPTY repaints the screen with its own escape stream, so
        // look for the line instead of assuming it is the first one.
        let lines = term.screen_lines();
        let row = lines
            .iter()
            .position(|l| l == "red true")
            .unwrap_or_else(|| panic!("no 'red true' line; {context}"));
        assert!(
            lines.iter().skip(row + 1).any(|l| !l.is_empty()),
            "uname output missing; {context}"
        );
        let cells = &term.term().grid()[Line(i32::try_from(row).unwrap())];
        assert_eq!(
            cells[Column(0)].fg,
            Color::Named(NamedColor::Red),
            "{context}"
        );
        assert!(
            matches!(cells[Column(4)].fg, Color::Spec(c) if (c.r, c.g, c.b) == (10, 20, 30)),
            "{context}"
        );
    });
}

#[test]
fn rsa_host_key_needs_opt_in() {
    let Some(sshd) = Sshd::start(SshdOptions {
        host_key: "rsa",
        ..SshdOptions::default()
    }) else {
        return;
    };
    block_on(async {
        // Default policy: no RSA host key algorithm is offered, so
        // negotiation fails before any key is checked.
        let policy = Arc::new(CountingPolicy::new(true));
        let r = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(Arc::new(MemoryStorage::new())),
            policy.clone(),
        )
        .await;
        assert!(
            r.is_err(),
            "connected to an RSA-only server with RSA disabled"
        );
        assert_eq!(policy.asked(), 0);

        // Opt in: rsa-sha2 is used and the key is recorded as ssh-rsa.
        let storage = Arc::new(MemoryStorage::new());
        let s = Session::connect(
            &sshd.options_with(AlgorithmPolicy::default().with_rsa_sha2(true)),
            &TcpConnector,
            KnownHostsStore::new(storage.clone()).hash_new_entries(false),
            Arc::new(CountingPolicy::new(true)),
        )
        .await
        .unwrap();
        assert_eq!(s.negotiated().unwrap().host_key, "rsa-sha2-512");
        s.disconnect().await.unwrap();
        assert!(known_hosts_text(&storage).contains(" ssh-rsa "));
    });
}

#[test]
fn legacy_algorithms_reach_an_old_server_only_when_switched_on() {
    // A server with nothing newer than ECDH-NIST, AES-CTR and plain HMAC.
    let Some(sshd) = Sshd::start(SshdOptions {
        extra_config: "KexAlgorithms ecdh-sha2-nistp256\nCiphers aes128-ctr\nMACs hmac-sha2-256\n",
        ..SshdOptions::default()
    }) else {
        return;
    };
    block_on(async {
        let r = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(Arc::new(MemoryStorage::new())),
            Arc::new(CountingPolicy::new(true)),
        )
        .await;
        assert!(r.is_err(), "connected with legacy algorithms off");

        let s = Session::connect(
            &sshd.options_with(AlgorithmPolicy::default().with_legacy(true)),
            &TcpConnector,
            KnownHostsStore::new(Arc::new(MemoryStorage::new())),
            Arc::new(CountingPolicy::new(true)),
        )
        .await
        .unwrap();
        let n = s.negotiated().unwrap();
        assert_eq!(
            n.legacy(),
            ["ecdh-sha2-nistp256", "aes128-ctr", "hmac-sha2-256"]
        );
        s.disconnect().await.unwrap();
    });
}

#[test]
fn rsa_user_key_needs_opt_in() {
    let Some(sshd) = Sshd::start(SshdOptions {
        user_key: "rsa",
        ..SshdOptions::default()
    }) else {
        return;
    };
    block_on(async {
        let mut s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(sshd.trusted_storage()),
            Arc::new(RejectUnknown),
        )
        .await
        .unwrap();
        let err = s.authenticate_key(sshd.user_key()).await.unwrap_err();
        assert!(matches!(err, Error::AlgorithmNotAllowed(_)), "{err}");

        let mut s = Session::connect(
            &sshd.options_with(AlgorithmPolicy::default().with_rsa_sha2(true)),
            &TcpConnector,
            KnownHostsStore::new(sshd.trusted_storage()),
            Arc::new(RejectUnknown),
        )
        .await
        .unwrap();
        let r = s.authenticate_key(sshd.user_key()).await.unwrap();
        assert!(r.is_success(), "{r:?}\n{}", sshd.log());
        let out = s.exec("echo ok").await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), "ok");
    });
}

/// Agent connector for a Unix socket, as the platform crate would provide.
#[cfg(unix)]
struct UnixAgent(std::path::PathBuf);

#[cfg(unix)]
impl fero_core::traits::AgentConnector for UnixAgent {
    fn connect(
        &self,
    ) -> fero_core::traits::BoxFuture<'_, std::io::Result<fero_core::traits::BoxedStream>> {
        Box::pin(async move {
            let s = tokio::net::UnixStream::connect(&self.0).await?;
            Ok(Box::new(s) as fero_core::traits::BoxedStream)
        })
    }
}

/// Agent connector for the Windows OpenSSH agent named pipe.
#[cfg(windows)]
struct PipeAgent;

#[cfg(windows)]
impl fero_core::traits::AgentConnector for PipeAgent {
    fn connect(
        &self,
    ) -> fero_core::traits::BoxFuture<'_, std::io::Result<fero_core::traits::BoxedStream>> {
        Box::pin(async move {
            let s = tokio::net::windows::named_pipe::ClientOptions::new()
                .open(r"\\.\pipe\openssh-ssh-agent")?;
            Ok(Box::new(s) as fero_core::traits::BoxedStream)
        })
    }
}

#[test]
fn agent_authentication() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    // An unrelated key first, to check that the agent tries each identity.
    let decoy = support::keygen(&sshd.sshd, &sshd.dir.0, "decoy", "ed25519");

    #[cfg(unix)]
    let (agent, _guard) = {
        let sock = sshd.dir.0.join("agent.sock");
        let child = std::process::Command::new(support::tool(&sshd.sshd, "ssh-agent"))
            .arg("-D")
            .arg("-a")
            .arg(&sock)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn ssh-agent");
        let guard = support::KillOnDrop(child);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !sock.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "ssh-agent did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        (UnixAgent(sock.clone()), (guard, sock))
    };
    #[cfg(windows)]
    let (agent, _guard) = {
        if std::env::var("FERO_TEST_WINDOWS_AGENT").as_deref() != Ok("1") {
            eprintln!("skipping: set FERO_TEST_WINDOWS_AGENT=1 with ssh-agent running");
            return;
        }
        (PipeAgent, ())
    };

    for key in [&decoy, &sshd.user_key_path] {
        let mut cmd = std::process::Command::new(support::agent_add_tool(&sshd.sshd));
        #[cfg(unix)]
        cmd.env("SSH_AUTH_SOCK", &_guard.1);
        // Fail instead of prompting if a passphrase were ever needed.
        let out = cmd
            .env("SSH_ASKPASS_REQUIRE", "never")
            .stdin(std::process::Stdio::null())
            .arg(key)
            .output()
            .expect("run ssh-add");
        assert!(out.status.success(), "ssh-add failed: {out:?}");
    }

    block_on(async {
        let mut s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(sshd.trusted_storage()),
            Arc::new(RejectUnknown),
        )
        .await
        .unwrap();
        let r = s.authenticate_agent(&agent).await.unwrap();
        assert!(r.is_success(), "{r:?}\n{}", sshd.log());
        let out = s.exec("echo via-agent").await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), "via-agent");
    });

    #[cfg(windows)]
    {
        let _ = std::process::Command::new(support::agent_add_tool(&sshd.sshd))
            .arg("-D")
            .output();
    }
}

/// The agent requests a test reads off a forwarded agent channel: the
/// first message's type, answered with an empty key list.
#[cfg(unix)]
async fn answer_no_identities(mut s: fero_core::ssh::BoxedAgentStream) -> u8 {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut len = [0u8; 4];
    s.read_exact(&mut len).await.unwrap();
    let mut msg = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut msg).await.unwrap();
    // SSH_AGENT_IDENTITIES_ANSWER, no keys.
    s.write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0]).await.unwrap();
    s.flush().await.unwrap();
    msg[0]
}

// Windows' sshd has no agent forwarding to test against.
#[cfg(unix)]
#[test]
fn agent_forwarding_reaches_the_application_only_when_accepted() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let s = sshd.connect_authenticated().await;
        // Asked for, but not accepted here: the server's channel is refused.
        let mut ch = s
            .open_shell_with(&PtyRequest::new(100, 24), true)
            .await
            .unwrap();
        let mut term = Terminal::new(100, 24, TerminalSettings::default());
        ch.write(b"ssh-add -l; echo FIRST$?\n").await.unwrap();
        read_until(&mut ch, &mut term, |l| {
            l.iter().any(|x| x.starts_with("FIRST"))
        })
        .await;
        let screen = term.screen_text();
        assert!(
            !screen.contains("FIRST0") && !screen.contains("no identities"),
            "{screen}"
        );

        // Accepted: the agent protocol arrives on a stream.
        let mut agents = s.accept_agent_forwarding();
        let served =
            tokio::spawn(async move { answer_no_identities(agents.recv().await.unwrap()).await });
        ch.write(b"ssh-add -l; echo SECOND$?\n").await.unwrap();
        read_until(&mut ch, &mut term, |l| l.iter().any(|x| x == "SECOND1")).await;
        assert!(
            term.screen_text().contains("no identities"),
            "{}",
            term.screen_text()
        );
        // SSH_AGENTC_REQUEST_IDENTITIES.
        assert_eq!(served.await.unwrap(), 11);

        // A connection that never asks gets no agent at all. (sshd's agent
        // socket is per connection: once asked, later shells on the same
        // connection have it too.)
        let s = sshd.connect_authenticated().await;
        let mut plain = s.open_shell(&PtyRequest::new(100, 24)).await.unwrap();
        let mut t2 = Terminal::new(100, 24, TerminalSettings::default());
        plain
            .write(b"echo SOCK${SSH_AUTH_SOCK:+set}END\n")
            .await
            .unwrap();
        read_until(&mut plain, &mut t2, |l| l.iter().any(|x| x == "SOCKEND")).await;
    });
}

/// An X program on the server that connects to `$DISPLAY`, sends a
/// connection setup with `cookie`, and prints what came back.
const X_CLIENT: &str = r#"python3 -c '
import os, socket, struct, sys
d = os.environ.get("DISPLAY", "")
print("DISPLAY=" + d)
if not d:
    sys.exit(0)
n = int(d.rsplit(":", 1)[1].split(".")[0])
s = socket.create_connection(("127.0.0.1", 6000 + n))
name, data = b"MIT-MAGIC-COOKIE-1", bytes.fromhex(sys.argv[1])
pad = lambda b: b + bytes(-len(b) % 4)
s.sendall(b"l\0" + struct.pack("<HHHH", 11, 0, len(name), len(data)) + b"\0\0" + pad(name) + pad(data))
print("GOT=" + s.recv(16).decode())
' "#;

#[test]
fn x11_channels_reach_the_application_only_when_accepted() {
    let Some(sshd) = Sshd::start(SshdOptions {
        extra_config: "X11Forwarding yes\nX11UseLocalhost yes\nX11DisplayOffset 60\n",
        ..SshdOptions::default()
    }) else {
        return;
    };
    let cookie = [0x5a_u8; 16];
    let x11 = || {
        ChannelOptions::default().with_x11(Some(fero_core::ssh::X11Request::mit_cookie(&cookie, 0)))
    };
    let command = format!("{X_CLIENT} {}", "5a".repeat(16));
    block_on(async {
        // Asked for but not accepted: the program's connection fails.
        let s = sshd.connect_authenticated().await;
        let out = s.open_session(Some(&command), None, &x11()).await.unwrap();
        let out = collect(out).await;
        // An sshd that cannot forward X11 sets no DISPLAY: Windows'
        // OpenSSH has no X11, macOS's has no xauth to set the cookie with.
        if out.lines().any(|l| l == "DISPLAY=") {
            eprintln!("skipped: this sshd does not forward X11 (no DISPLAY)");
            return;
        }
        assert!(out.contains("DISPLAY=localhost:6"), "{out}");
        // Nothing came back. sshd closes the program's connection when the
        // channel is refused: depending on timing that is a reset (a
        // traceback, which quotes the source: hence at a line's start) or
        // an orderly close (an empty `GOT=`).
        assert!(
            !out.lines().any(|l| l.starts_with("GOT=") && l != "GOT="),
            "{out}"
        );

        // Accepted: the setup arrives as sent, with the cookie.
        let s = sshd.connect_authenticated().await;
        let mut displays = s.accept_x11();
        let ch = s.open_session(Some(&command), None, &x11()).await.unwrap();
        let served = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let mut c = displays.recv().await.unwrap();
            let mut setup = [0u8; 48];
            c.stream.read_exact(&mut setup).await.unwrap();
            c.stream.write_all(b"hello-x").await.unwrap();
            c.stream.flush().await.unwrap();
            setup
        });
        let out = collect(ch).await;
        assert!(out.contains("GOT=hello-x"), "{out}");
        let setup = served.await.unwrap();
        assert_eq!(&setup[12..30], b"MIT-MAGIC-COOKIE-1");
        assert_eq!(&setup[32..48], &cookie);

        // Not asked for: no DISPLAY.
        let ch = s
            .open_session(
                Some("echo DISPLAY=$DISPLAY."),
                None,
                &ChannelOptions::default(),
            )
            .await
            .unwrap();
        assert!(collect(ch).await.contains("DISPLAY=."));
    });
}

async fn collect(mut ch: fero_core::ssh::Channel) -> String {
    let mut out = Vec::new();
    while let Some(e) = ch.next_event().await {
        match e {
            ChannelEvent::Data(d) | ChannelEvent::ExtendedData { data: d, .. } => out.extend(d),
            _ => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn cert_sshd(principals: &'static str, validity: &'static str) -> Option<Sshd> {
    Sshd::start(SshdOptions {
        host_cert: Some(HostCert {
            principals,
            validity,
        }),
        ..SshdOptions::default()
    })
}

/// Connect with `known_hosts` as the database; returns the result, how
/// often the user was asked, and the database afterwards.
async fn connect_with(sshd: &Sshd, known_hosts: String) -> (Result<Session, Error>, usize, String) {
    let storage = Arc::new(MemoryStorage::new());
    storage
        .write(&StorageKey::KnownHosts, known_hosts.as_bytes())
        .unwrap();
    let policy = Arc::new(CountingPolicy::new(true));
    let r = Session::connect(
        &sshd.options(),
        &TcpConnector,
        KnownHostsStore::new(storage.clone()).hash_new_entries(false),
        policy.clone(),
    )
    .await;
    (r, policy.asked(), known_hosts_text(&storage))
}

#[test]
fn host_certificates_from_a_trusted_ca_are_accepted_without_asking() {
    let Some(sshd) = cert_sshd("127.0.0.1,host.example", "-5m:+1h") else {
        return;
    };
    let ca = sshd.ca_pub.clone().unwrap();
    let port = sshd.port;
    block_on(async {
        // Trusted for this host: accepted, nothing asked or recorded.
        let lines = format!("@cert-authority [127.0.0.1]:{port},*.example {ca}\n");
        let (r, asked, after) = connect_with(&sshd, lines.clone()).await;
        let s = r.unwrap();
        assert_eq!(asked, 0);
        assert_eq!(after, lines);
        let info = s.host_certificate().unwrap();
        assert_eq!(info.key_id, "test-host");
        assert!(s.host_key().is_none(), "a certificate, not a plain key");
        assert!(info.ca_fingerprint.starts_with("SHA256:"));
        s.disconnect().await.unwrap();

        // A CA for other hosts only: no certificate is asked for, the plain
        // key is unknown and the user is asked.
        let (r, asked, _) = connect_with(&sshd, format!("@cert-authority *.example {ca}\n")).await;
        assert!(r.unwrap().host_certificate().is_none());
        assert_eq!(asked, 1);

        // Another CA for this host: refused.
        let other = sshd.host_pub.clone();
        let (r, asked, _) = connect_with(
            &sshd,
            format!("@cert-authority [127.0.0.1]:{port} {other}\n"),
        )
        .await;
        let e = r.err().unwrap();
        assert!(
            e.to_string().contains("that known_hosts does not trust"),
            "{e}"
        );
        assert_eq!(asked, 0);

        // The CA revoked: refused.
        let (r, _, _) = connect_with(
            &sshd,
            format!("@cert-authority [127.0.0.1]:{port} {ca}\n@revoked * {ca}\n"),
        )
        .await;
        assert!(r.err().unwrap().to_string().contains("revoked CA"));
    });
}

#[test]
fn host_certificates_for_other_names_or_times_are_refused() {
    for (principals, validity, reason) in [
        ("other.example", "-5m:+1h", "is not for 127.0.0.1"),
        ("127.0.0.1", "-2d:-1d", "has expired"),
        ("127.0.0.1", "+1d:+2d", "is not valid yet"),
    ] {
        let Some(sshd) = cert_sshd(principals, validity) else {
            return;
        };
        let ca = sshd.ca_pub.clone().unwrap();
        let port = sshd.port;
        block_on(async {
            let (r, asked, _) =
                connect_with(&sshd, format!("@cert-authority [127.0.0.1]:{port} {ca}\n")).await;
            let e = r.err().unwrap();
            assert!(
                matches!(e, Error::HostCertificateRejected { .. })
                    && e.to_string().contains(reason),
                "{principals} {validity}: {e}"
            );
            assert_eq!(asked, 0);
        });
    }
}

#[test]
fn update_host_keys_adds_proven_keys_and_drops_stale_ones() {
    let Some(sshd) = Sshd::start(SshdOptions {
        second_host_key: Some("ecdsa"),
        ..SshdOptions::default()
    }) else {
        return;
    };
    let port = sshd.port;
    let host = sshd.host_pub.clone();
    let host2 = sshd.host2_pub.clone().unwrap();
    let key = |line: &str| russh::keys::PublicKey::from_openssh(line).unwrap();
    let stale = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILD9CB+QQtrtJGxuJaZJjWP21wnWGjzGRxrLaBL1cDMV";
    block_on(async {
        let name = format!("[127.0.0.1]:{port}");
        let storage = Arc::new(MemoryStorage::new());
        let start = format!("# mine\n{name} {host}\n{name} {stale}\nother.example {stale}\n");
        storage
            .write(&StorageKey::KnownHosts, start.as_bytes())
            .unwrap();
        let store = KnownHostsStore::new(storage.clone()).hash_new_entries(false);
        let mut s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            store.clone(),
            Arc::new(CountingPolicy::new(false)),
        )
        .await
        .unwrap();
        assert!(
            s.authenticate_key(sshd.user_key())
                .await
                .unwrap()
                .is_success()
        );
        let u = s
            .host_key_update(Duration::from_secs(5))
            .await
            .unwrap()
            .expect("an update");
        assert_eq!(u.added.len(), 1);
        assert_eq!(u.added[0].key_data(), key(&host2).key_data());
        assert_eq!(u.removed.len(), 1);
        assert_eq!(u.removed[0].key_data(), key(stale).key_data());
        store.apply_update(&u).unwrap();
        let after = known_hosts_text(&storage);
        assert!(
            after.starts_with(&format!("# mine\n{name} {host}\nother.example {stale}\n")),
            "{after}"
        );
        assert!(
            after.contains(&format!(
                "{name} {}",
                host2.split(' ').take(2).collect::<Vec<_>>().join(" ")
            )),
            "{after}"
        );
        assert!(!after.contains(&format!("{name} {stale}")));
        // Now nothing is left to change.
        s.disconnect().await.unwrap();
        let mut s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            store.clone(),
            Arc::new(CountingPolicy::new(false)),
        )
        .await
        .unwrap();
        assert!(
            s.authenticate_key(sshd.user_key())
                .await
                .unwrap()
                .is_success()
        );
        assert_eq!(
            s.host_key_update(Duration::from_secs(5)).await.unwrap(),
            None
        );

        // A line shared with other names: no update.
        let storage = Arc::new(MemoryStorage::new());
        let shared = format!("{name},alias.example {host}\n");
        storage
            .write(&StorageKey::KnownHosts, shared.as_bytes())
            .unwrap();
        let store = KnownHostsStore::new(storage.clone()).hash_new_entries(false);
        let mut s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            store,
            Arc::new(CountingPolicy::new(false)),
        )
        .await
        .unwrap();
        assert!(
            s.authenticate_key(sshd.user_key())
                .await
                .unwrap()
                .is_success()
        );
        assert_eq!(
            s.host_key_update(Duration::from_secs(5)).await.unwrap(),
            None
        );
        assert_eq!(known_hosts_text(&storage), shared);
    });
}

/// A FIDO security key behind an agent, as `ssh-agent` with a YubiKey
/// would be: the agent lists an `sk-ssh-ed25519@openssh.com` key and signs
/// the way an authenticator does (over SHA-256("ssh:"), the flags, the
/// counter and SHA-256 of the data). Played here by an Ed25519 key.
#[cfg(unix)]
#[test]
fn security_keys_log_in_through_the_agent() {
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::ssh_key::public::{KeyData, SkEd25519};
    use russh::keys::ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey, Signature};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    let ed = Ed25519Keypair::from_seed(&[7; 32]);
    let sk = PublicKey::new(
        KeyData::SkEd25519(SkEd25519::new(ed.public, "ssh:")),
        "a security key",
    );
    let authorized = sshd.dir.0.join("authorized_keys");
    let mut lines = std::fs::read_to_string(&authorized).unwrap();
    lines.push_str(&format!("{}\n", sk.to_openssh().unwrap()));
    std::fs::write(&authorized, lines).unwrap();
    let blob = sk.to_bytes().unwrap();

    let sock = sshd.dir.0.join("sk-agent.sock");
    block_on(async move {
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let serve_blob = blob.clone();
        let device = PrivateKey::from(ed);
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut counter = 0u32;
            loop {
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut m = vec![0u8; u32::from_be_bytes(len) as usize];
                s.read_exact(&mut m).await.unwrap();
                let string = |out: &mut Vec<u8>, b: &[u8]| {
                    out.extend((b.len() as u32).to_be_bytes());
                    out.extend(b);
                };
                let mut reply = Vec::new();
                match m[0] {
                    11 => {
                        reply.push(12);
                        reply.extend(1u32.to_be_bytes());
                        string(&mut reply, &serve_blob);
                        string(&mut reply, b"sk");
                    }
                    13 => {
                        let n = u32::from_be_bytes(m[1..5].try_into().unwrap()) as usize;
                        assert_eq!(&m[5..5 + n], serve_blob.as_slice());
                        let dl = u32::from_be_bytes(m[5 + n..9 + n].try_into().unwrap()) as usize;
                        let data = &m[9 + n..9 + n + dl];
                        counter += 1;
                        // What the authenticator signs.
                        let mut signed = HashAlg::Sha256.digest(b"ssh:");
                        signed.push(0x01); // user present
                        signed.extend(counter.to_be_bytes());
                        signed.extend(HashAlg::Sha256.digest(data));
                        let sig: Signature = russh::keys::signature::Signer::sign(&device, &signed);
                        let mut raw = sig.as_bytes().to_vec();
                        raw.push(0x01);
                        raw.extend(counter.to_be_bytes());
                        let sig = Signature::new(Algorithm::SkEd25519, raw).unwrap();
                        // As OpenSSH's agent does: algorithm, signature, flags, counter.
                        let mut body = Vec::new();
                        string(&mut body, b"sk-ssh-ed25519@openssh.com");
                        string(&mut body, &sig.as_bytes()[..64]);
                        body.push(0x01);
                        body.extend(counter.to_be_bytes());
                        reply.push(14);
                        string(&mut reply, &body);
                    }
                    _ => reply.push(5),
                }
                let mut out = (reply.len() as u32).to_be_bytes().to_vec();
                out.extend(reply);
                s.write_all(&out).await.unwrap();
            }
        });
        let mut s = Session::connect(
            &sshd.options(),
            &TcpConnector,
            KnownHostsStore::new(sshd.trusted_storage()),
            Arc::new(RejectUnknown),
        )
        .await
        .unwrap();
        let r = s.authenticate_agent(&UnixAgent(sock)).await.unwrap();
        assert!(r.is_success(), "{r:?}\n{}", sshd.log());
        let out = s.exec("echo via-security-key").await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim_end(),
            "via-security-key"
        );
    });
}
