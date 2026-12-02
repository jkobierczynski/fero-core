// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! tmux control mode against a real tmux, over a real OpenSSH server.
//!
//! Skipped where tmux is not installed (Windows, macOS runners without it).

mod support;

use std::time::Duration;

use fero_core::ssh::{ChannelEvent, ChannelReader, ChannelWriter, PtyRequest, Session};
use fero_core::term::{Terminal, TerminalSettings};
use fero_core::tmux::{Controller, Demux, Event, PaneId, Segment, Split};
use support::{Sshd, SshdOptions, block_on};

fn tmux_path() -> Option<String> {
    if cfg!(windows) {
        return None;
    }
    let out = std::process::Command::new("sh")
        .args(["-c", "command -v tmux"])
        .output()
        .ok()?;
    let p = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (!p.is_empty()).then_some(p)
}

/// Kills the test's tmux server when dropped, also when the test panics.
struct KillServer {
    tmux: String,
    socket: String,
}

impl Drop for KillServer {
    fn drop(&mut self) {
        let _ = std::process::Command::new(&self.tmux)
            .args(["-S", &self.socket, "kill-server"])
            .output();
    }
}

struct Client {
    reader: ChannelReader,
    writer: ChannelWriter,
    demux: Demux,
    ctrl: Controller,
    ended: bool,
    log: Vec<String>,
}

impl Client {
    async fn open(session: &Session, command: &str) -> Self {
        let channel = session
            .open_exec(command, Some(&PtyRequest::new(80, 24)))
            .await
            .unwrap();
        let (reader, writer) = channel.split();
        let mut c = Self {
            reader,
            writer,
            demux: Demux::new(),
            ctrl: Controller::new(80, 24, 100),
            ended: false,
            log: Vec::new(),
        };
        c.flush().await;
        c
    }

    async fn flush(&mut self) {
        let out = self.ctrl.take_output();
        if !out.is_empty() {
            self.writer.write(&out).await.unwrap();
        }
    }

    /// Run until `done` returns true for an event (collecting all events).
    async fn until(&mut self, what: &str, mut done: impl FnMut(&Event) -> bool) -> Vec<Event> {
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let ev = tokio::time::timeout_at(deadline, self.reader.next_event())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "timed out waiting for {what}; log:\n{}",
                        self.log.join("\n")
                    )
                });
            let Some(ev) = ev else {
                panic!(
                    "channel closed waiting for {what}; log:\n{}",
                    self.log.join("\n")
                );
            };
            let ChannelEvent::Data(d) = ev else { continue };
            let mut hit = false;
            for seg in self.demux.feed(&d) {
                match seg {
                    Segment::Control(item) => {
                        for e in self.ctrl.handle(item) {
                            self.log.push(format!("{e:?}").chars().take(160).collect());
                            hit |= done(&e);
                            seen.push(e);
                        }
                    }
                    Segment::ControlEnd => self.ended = true,
                    Segment::Terminal(t) => {
                        self.log
                            .push(format!("terminal: {:?}", String::from_utf8_lossy(&t)));
                    }
                    Segment::ControlStart => self.log.push("control start".into()),
                }
            }
            self.flush().await;
            if hit {
                return seen;
            }
        }
    }
}

fn screen(term: &mut Terminal, events: &[Event], pane: PaneId) -> String {
    for e in events {
        match e {
            Event::PaneSnapshot { pane: p, data } | Event::PaneOutput { pane: p, data }
                if *p == pane =>
            {
                term.advance(data);
            }
            _ => {}
        }
    }
    term.screen_text()
}

#[test]
fn control_mode_attach_type_split_detach_reattach() {
    let Some(tmux) = tmux_path() else {
        assert!(
            std::env::var("FERO_REQUIRE_TMUX").is_err(),
            "FERO_REQUIRE_TMUX is set but tmux is not installed"
        );
        eprintln!("tmux not installed; skipping");
        return;
    };
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    // The socket lives in the test's directory, removed afterwards.
    let socket_path = format!("{}/tmux.sock", support::cfg_path(&sshd.dir.0));
    let _guard = KillServer {
        tmux: tmux.clone(),
        socket: socket_path.clone(),
    };
    // A clean server: no user config, a plain shell prompt.
    let new = format!(
        "{tmux} -S {socket_path} -f /dev/null -CC new-session -s fero -x 80 -y 24 'env PS1=\"$ \" sh'"
    );
    block_on(async {
        let session = sshd.connect_authenticated().await;

        let mut c = Client::open(&session, &new).await;
        let ev = c
            .until("the first window", |e| {
                matches!(e, Event::PaneSnapshot { .. })
            })
            .await;
        let Some(Event::WindowAdded(w)) = ev.iter().find(|e| matches!(e, Event::WindowAdded(_)))
        else {
            panic!("{ev:?}");
        };
        let window = w.id;
        let pane = c.ctrl.windows()[&window].layout.as_ref().unwrap().panes()[0];
        assert!(
            ev.contains(&Event::Attached {
                session: "fero".into()
            }),
            "{ev:?}"
        );
        let socket = ev
            .iter()
            .find_map(|e| match e {
                Event::Server { version, socket } => {
                    assert!(!version.is_empty());
                    Some(socket.clone())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("no server info: {ev:?}"));
        assert_eq!(socket, socket_path);

        // Typing goes through send-keys; the output comes back as %output.
        c.ctrl.send_keys(pane, b"echo fero-$((6*7))\r");
        c.flush().await;
        let mut term = Terminal::new(80, 24, TerminalSettings::default());
        let mut all = ev.clone();
        // Output can arrive in any number of pieces.
        let mut echoed = String::new();
        let ev = c
            .until("the echo", |e| {
                if let Event::PaneOutput { data, .. } = e {
                    echoed.push_str(&String::from_utf8_lossy(data));
                }
                echoed.contains("fero-42\r\n")
            })
            .await;
        all.extend(ev);
        let text = screen(&mut term, &all, pane);
        assert!(
            text.lines()
                .any(|l| l.trim_end().ends_with("fero-42") && !l.contains("echo")),
            "{text}"
        );

        // Named keys are encoded by tmux for the pane's terminal type
        // (Home is ESC [1~ for TERM=screen or tmux, not xterm's ESC O H).
        c.ctrl.send_keys(pane, b"cat -v\r");
        c.flush().await;
        assert!(c.ctrl.send_key(pane, "Home"));
        c.ctrl.send_keys(pane, b"\r");
        c.flush().await;
        let mut seen = String::new();
        c.until("cat -v showing Home", |e| {
            if let Event::PaneOutput { data, .. } = e {
                seen.push_str(&String::from_utf8_lossy(data));
            }
            seen.contains("^[[1~") || seen.contains("^[[H")
        })
        .await;
        assert!(seen.contains("^[[1~"), "{seen:?}");
        c.ctrl.send_keys(pane, b"\x03");
        c.flush().await;

        // Split: a second pane, side by side.
        c.ctrl.split(pane, Split::Right);
        c.flush().await;
        let ev = c
            .until(
                "the split",
                |e| matches!(e, Event::Layout { layout, .. } if layout.panes().len() == 2),
            )
            .await;
        let Some(Event::Layout { layout, .. }) =
            ev.iter().find(|e| matches!(e, Event::Layout { .. }))
        else {
            unreachable!()
        };
        let left = layout.find(pane).unwrap();
        let right = layout.find(layout.panes()[1]).unwrap();
        assert_eq!(left.cols + 1 + right.cols, 80, "{layout:?}");
        assert_eq!(right.x, left.cols + 1);

        // A second window.
        c.ctrl.new_window();
        c.flush().await;
        c.until("the new window", |e| matches!(e, Event::WindowAdded(_)))
            .await;
        assert_eq!(c.ctrl.windows().len(), 2);

        // A second client on the session; Detach other clients sends it
        // away and keeps this one.
        let mut other = Client::open(
            &session,
            &format!("{tmux} -S {socket_path} -CC attach -t fero"),
        )
        .await;
        other
            .until("the other client", |e| matches!(e, Event::Attached { .. }))
            .await;
        c.ctrl.detach_others();
        c.flush().await;
        let ev = c
            .until("the others detached", |e| {
                matches!(e, Event::DetachedOthers(_))
            })
            .await;
        assert!(ev.contains(&Event::DetachedOthers(1)), "{ev:?}");
        other
            .until("the other's exit", |e| matches!(e, Event::Exit { .. }))
            .await;

        // The sessions, a new one, and back.
        c.ctrl.list_sessions();
        c.flush().await;
        let ev = c
            .until("the sessions", |e| matches!(e, Event::Sessions(_)))
            .await;
        assert!(ev.contains(&Event::Sessions(vec!["fero".into()])), "{ev:?}");
        c.ctrl.new_session();
        c.flush().await;
        let ev = c
            .until(
                "the new session",
                |e| matches!(e, Event::Attached { session } if session != "fero"),
            )
            .await;
        assert!(
            c.ctrl.windows().is_empty() || ev.iter().any(|e| matches!(e, Event::WindowAdded(_)))
        );
        c.ctrl.switch_session("fero");
        c.flush().await;
        c.until(
            "back on fero",
            |e| matches!(e, Event::Attached { session } if session == "fero"),
        )
        .await;
        let mut added = 0;
        c.until("fero's windows", |e| {
            added += usize::from(matches!(e, Event::WindowAdded(_)));
            added == 2
        })
        .await;

        // Detach: tmux leaves control mode, the session keeps running.
        c.ctrl.detach();
        c.flush().await;
        c.until("exit", |e| matches!(e, Event::Exit { .. })).await;

        // Reattach (as after a reconnect) to the same server by its socket
        // path: both windows come back, and the first pane's screen is
        // restored from a snapshot.
        let attach = format!("{tmux} -S {socket} -CC attach -t fero");
        let mut c2 = Client::open(&session, &attach).await;
        let mut snaps = 0;
        let ev = c2
            .until("the snapshots", |e| {
                snaps += usize::from(matches!(e, Event::PaneSnapshot { .. }));
                snaps == 3
            })
            .await;
        assert_eq!(c2.ctrl.windows().len(), 2, "{ev:?}");
        let mut term = Terminal::new(left.cols, left.rows, TerminalSettings::default());
        let text = screen(&mut term, &ev, pane);
        assert!(
            text.lines()
                .any(|l| l.trim_end().ends_with("fero-42") && !l.contains("echo")),
            "restored screen:\n{text}"
        );

        let _ = session
            .exec(&format!("{tmux} -S {socket} kill-server"))
            .await;
        let _ = c2
            .until("exit after kill-server", |e| {
                matches!(e, Event::Exit { .. })
            })
            .await;
    });
}

/// Each window sized on its own (FeroShell layout): a window opened for a
/// token reports which it is, and two windows keep different sizes.
#[test]
fn windows_get_their_own_sizes() {
    let Some(tmux) = tmux_path() else {
        assert!(
            std::env::var("FERO_REQUIRE_TMUX").is_err(),
            "FERO_REQUIRE_TMUX is set but tmux is not installed"
        );
        eprintln!("tmux not installed; skipping");
        return;
    };
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    let socket_path = format!("{}/tmux.sock", support::cfg_path(&sshd.dir.0));
    let _guard = KillServer {
        tmux: tmux.clone(),
        socket: socket_path.clone(),
    };
    let new = format!(
        "{tmux} -S {socket_path} -f /dev/null -CC new-session -s sizes -x 80 -y 24 'env PS1=\"$ \" sh'"
    );
    block_on(async {
        let session = sshd.connect_authenticated().await;
        let mut c = Client::open(&session, &new).await;
        let ev = c
            .until("the first window", |e| {
                matches!(e, Event::PaneSnapshot { .. })
            })
            .await;
        let Some(Event::WindowAdded(first)) =
            ev.iter().find(|e| matches!(e, Event::WindowAdded(_)))
        else {
            panic!("{ev:?}");
        };
        let first = first.id;
        let version = ev
            .iter()
            .find_map(|e| match e {
                Event::Server { version, .. } => Some(version.clone()),
                _ => None,
            })
            .unwrap();
        if !fero_core::tmux::at_least(&version, 3, 3) {
            eprintln!("tmux {version} has no per-window sizes; skipping");
            return;
        }

        c.ctrl.new_window_for(7, Some("/tmp"));
        c.flush().await;
        let ev = c
            .until("the window asked for", |e| {
                matches!(e, Event::WindowCreated { token: 7, .. })
            })
            .await;
        let second = ev
            .iter()
            .find_map(|e| match e {
                Event::WindowCreated { token: 7, window } => Some(*window),
                _ => None,
            })
            .unwrap();
        assert_ne!(second, first);

        let size_of = |c: &Client, w| {
            c.ctrl.windows()[&w]
                .layout
                .as_ref()
                .map(|l| (l.cols, l.rows))
        };
        c.ctrl.resize_window(first, 70, 20);
        c.ctrl.resize_window(second, 50, 12);
        c.flush().await;
        let (mut a, mut b) = (false, false);
        c.until("both sizes", |e| {
            if let Event::Layout { window, layout } = e {
                if *window == first {
                    a = (layout.cols, layout.rows) == (70, 20);
                }
                if *window == second {
                    b = (layout.cols, layout.rows) == (50, 12);
                }
            }
            a && b
        })
        .await;
        assert_eq!(size_of(&c, first), Some((70, 20)), "{}", c.log.join("\n"));
        assert_eq!(size_of(&c, second), Some((50, 12)), "{}", c.log.join("\n"));

        // Swap their places in the window list.
        let index = |c: &Client, w| c.ctrl.windows()[&w].index;
        let (i1, i2) = (index(&c, first), index(&c, second));
        c.ctrl.swap_windows(first, second);
        c.ctrl.detach();
        c.flush().await;
        c.until("the end", |e| matches!(e, Event::Exit { .. }))
            .await;
        let out = std::process::Command::new(&tmux)
            .args([
                "-S",
                &socket_path,
                "list-windows",
                "-F",
                "#{window_id} #{window_index}",
            ])
            .output()
            .unwrap();
        let listed = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(listed.contains(&format!("{first} {i2}")), "{listed}");
        assert!(listed.contains(&format!("{second} {i1}")), "{listed}");
    });
}
