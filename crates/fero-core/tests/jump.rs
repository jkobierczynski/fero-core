// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Jump hosts (ProxyJump) through real OpenSSH servers: each hop's host key
//! is checked and each hop authenticates on its own.

mod support;

use std::sync::Arc;

use fero_core::Error;
use fero_core::hostkeys::KnownHostsStore;
use fero_core::ssh::Session;
use fero_core::traits::{MemoryStorage, Storage, StorageKey};
use support::{CountingPolicy, Sshd, SshdOptions, block_on};

/// `known_hosts` that trusts all of `servers`.
fn trust(servers: &[&Sshd]) -> Arc<MemoryStorage> {
    let s = Arc::new(MemoryStorage::new());
    let text: String = servers
        .iter()
        .map(|d| format!("[127.0.0.1]:{} {}\n", d.port, d.host_pub))
        .collect();
    s.write(&StorageKey::KnownHosts, text.as_bytes()).unwrap();
    s
}

async fn via(
    hop: &Arc<Session>,
    to: &Sshd,
    storage: &Arc<MemoryStorage>,
    policy: Arc<CountingPolicy>,
) -> Result<Session, Error> {
    Session::connect_via(
        &to.options(),
        hop.clone(),
        KnownHostsStore::new(storage.clone()),
        policy,
    )
    .await
}

#[test]
fn two_hops_each_checked_and_authenticated() {
    let Some(a) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    // Different host and user key types, so each hop is clearly its own.
    let Some(b) = Sshd::start(SshdOptions {
        host_key: "ecdsa",
        user_key: "ecdsa",
        ..SshdOptions::default()
    }) else {
        return;
    };
    let Some(c) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let storage = trust(&[&a, &b, &c]);
        let strict = || Arc::new(CountingPolicy::new(false));

        let first = Arc::new(a.connect_authenticated().await);
        let mut second = via(&first, &b, &storage, strict())
            .await
            .unwrap_or_else(|e| panic!("via a to b: {e}\n{}", a.log()));
        // a's key does not open b.
        assert!(
            !second
                .authenticate_key(a.user_key())
                .await
                .unwrap()
                .is_success()
        );
        assert!(
            second
                .authenticate_key(b.user_key())
                .await
                .unwrap()
                .is_success()
        );
        let second = Arc::new(second);
        let mut third = via(&second, &c, &storage, strict()).await.unwrap();
        assert!(
            third
                .authenticate_key(c.user_key())
                .await
                .unwrap()
                .is_success()
        );

        // The command runs on c, reached through a and b.
        let out = third.exec("echo hop-42").await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hop-42");
        assert_eq!(out.exit_status, Some(0));

        // The chain keeps its hops open; dropping our handles changes nothing.
        drop(first);
        drop(second);
        let out = third.exec("echo still-here").await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "still-here");
        // SFTP runs through the chain too.
        let sftp = third.open_sftp().await.unwrap();
        assert!(sftp.canonicalize(".").await.unwrap().starts_with('/'));

        // b sees a connection from a (127.0.0.1), not from us directly.
        assert!(b.log().contains("Accepted publickey"), "{}", b.log());
        assert!(!third.is_closed());
        third.disconnect().await.unwrap();
    });
}

#[test]
fn host_key_of_a_later_hop_is_still_verified() {
    let Some(a) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    let Some(b) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let first = Arc::new(a.connect_authenticated().await);

        // Unknown: the policy is asked, for b's address, and refusing stops
        // the connection.
        let storage = trust(&[&a]);
        let policy = Arc::new(CountingPolicy::new(false));
        let err = via(&first, &b, &storage, policy.clone()).await.unwrap_err();
        assert!(matches!(err, Error::HostKeyNotAccepted { .. }), "{err}");
        assert_eq!(policy.asked(), 1);

        // Changed: b is recorded with a's key, so b's real key is blocked.
        let wrong = Arc::new(MemoryStorage::new());
        wrong
            .write(
                &StorageKey::KnownHosts,
                format!("[127.0.0.1]:{} {}\n", b.port, a.host_pub).as_bytes(),
            )
            .unwrap();
        let err = via(&first, &b, &wrong, Arc::new(CountingPolicy::new(true)))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::HostKeyChanged { .. }), "{err}");

        // The jump host is unaffected and still usable.
        let out = first.exec("echo ok").await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");
    });
}

#[test]
fn refused_tunnels() {
    let Some(a) = Sshd::start(SshdOptions {
        extra_config: "AllowTcpForwarding no",
        ..SshdOptions::default()
    }) else {
        return;
    };
    let Some(b) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        // Forwarding disabled on the jump host.
        let first = Arc::new(a.connect_authenticated().await);
        let err = via(
            &first,
            &b,
            &trust(&[&b]),
            Arc::new(CountingPolicy::new(false)),
        )
        .await
        .unwrap_err();
        let Error::TunnelRefused { destination, .. } = &err else {
            panic!("{err}");
        };
        assert_eq!(*destination, format!("[127.0.0.1]:{}", b.port));

        // Nothing listening behind a working jump host.
        let jump = Arc::new(b.connect_authenticated().await);
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        // OpenSSH refuses the channel; Win32-OpenSSH opens it and closes it
        // when its own connection fails. Either way no data comes through.
        match jump.open_tunnel("127.0.0.1", closed).await {
            Err(Error::TunnelRefused { .. }) => {}
            Err(e) => panic!("unexpected error: {e}"),
            Ok(mut stream) => {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 16];
                let read =
                    tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut buf))
                        .await
                        .expect("the tunnel to a closed port did not end");
                assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
            }
        }
        // The connection survives a refused tunnel.
        assert!(!jump.is_closed());
    });
}
