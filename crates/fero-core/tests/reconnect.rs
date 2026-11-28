// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Telling a dropped connection from one that ended on purpose, through a
//! relay the test can cut or freeze, and connect timeouts.

mod support;

use std::sync::Arc;
use std::time::Duration;

use fero_core::Error;
use fero_core::hostkeys::KnownHostsStore;
use fero_core::ssh::{ConnectOptions, Session};
use fero_core::traits::{BoxFuture, BoxedStream, Connector};
use support::{CountingPolicy, Sshd, SshdOptions, block_on};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

/// What the relay does with the bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Relay {
    Pass,
    /// Stop forwarding but keep both ends open (a sleeping laptop, a
    /// silent network).
    Freeze,
    /// Close both ends.
    Cut,
}

/// Connects through a relay controlled by `control`.
struct RelayConnector {
    control: watch::Receiver<Relay>,
}

impl Connector for RelayConnector {
    fn connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, std::io::Result<BoxedStream>> {
        let mut control = self.control.clone();
        Box::pin(async move {
            let server = TcpStream::connect((host, port)).await?;
            let (client, relay) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (mut sr, mut sw) = server.into_split();
                let (mut rr, mut rw) = tokio::io::split(relay);
                let mut up = [0u8; 16 * 1024];
                let mut down = [0u8; 16 * 1024];
                loop {
                    let state = *control.borrow();
                    match state {
                        Relay::Cut => return,
                        Relay::Freeze => {
                            // Hold everything until told otherwise.
                            if control.changed().await.is_err() {
                                return;
                            }
                            continue;
                        }
                        Relay::Pass => {}
                    }
                    tokio::select! {
                        _ = control.changed() => {}
                        n = rr.read(&mut up) => match n {
                            Ok(0) | Err(_) => return,
                            Ok(n) => if sw.write_all(&up[..n]).await.is_err() { return },
                        },
                        n = sr.read(&mut down) => match n {
                            Ok(0) | Err(_) => return,
                            Ok(n) => if rw.write_all(&down[..n]).await.is_err() { return },
                        },
                    }
                }
            });
            Ok(Box::new(client) as BoxedStream)
        })
    }
}

async fn connect_relayed(d: &Sshd, mut options: ConnectOptions) -> (Session, watch::Sender<Relay>) {
    let (tx, rx) = watch::channel(Relay::Pass);
    options.user.clone_from(&d.user);
    let mut s = Session::connect(
        &options,
        &RelayConnector { control: rx },
        KnownHostsStore::new(d.trusted_storage()),
        Arc::new(CountingPolicy::new(false)),
    )
    .await
    .unwrap_or_else(|e| panic!("connect: {e}\n{}", d.log()));
    assert!(s.authenticate_key(d.user_key()).await.unwrap().is_success());
    (s, tx)
}

/// Wait until the session reports how it ended.
async fn ended(s: &Session, within: Duration) -> fero_core::ssh::SessionEnd {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        if let Some(end) = s.end_reason() {
            return end;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no end reason after {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[test]
fn a_cut_connection_is_a_drop() {
    let Some(d) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let (s, relay) = connect_relayed(&d, d.options()).await;
        assert_eq!(s.exec("echo up").await.unwrap().exit_status, Some(0));
        assert_eq!(s.end_reason(), None);
        relay.send(Relay::Cut).unwrap();
        // The next request notices.
        let _ = s.exec("echo gone").await;
        let end = ended(&s, Duration::from_secs(20)).await;
        assert!(end.is_drop(), "{end:?}");
    });
}

#[test]
fn unanswered_keepalives_are_a_drop() {
    let Some(d) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let mut o = d.options();
        o.keepalive_interval = Some(Duration::from_secs(1));
        o.keepalive_max = 2;
        let (s, relay) = connect_relayed(&d, o).await;
        assert_eq!(s.exec("echo up").await.unwrap().exit_status, Some(0));
        // A silent network: nothing arrives, nothing errors.
        relay.send(Relay::Freeze).unwrap();
        let started = tokio::time::Instant::now();
        let end = ended(&s, Duration::from_secs(20)).await;
        assert!(end.is_drop(), "{end:?}");
        assert!(started.elapsed() < Duration::from_secs(15));
    });
}

#[test]
fn a_silent_server_times_out() {
    block_on(async {
        // Accepts, then says nothing (no SSH banner).
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = l.accept().await {
                held.push(s);
            }
        });
        let mut o = ConnectOptions::new("127.0.0.1", port, "nobody");
        o.connect_timeout = Some(Duration::from_secs(1));
        let started = std::time::Instant::now();
        let err = Session::connect(
            &o,
            &support::TcpConnector,
            KnownHostsStore::new(Arc::new(fero_core::traits::MemoryStorage::new())),
            Arc::new(CountingPolicy::new(false)),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::Timeout { seconds: 1, .. }), "{err}");
        assert!(err.is_transient());
        assert!(started.elapsed() < Duration::from_secs(5));

        // A closed port is transient too.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let err = Session::connect(
            &ConnectOptions::new("127.0.0.1", closed, "nobody"),
            &support::TcpConnector,
            KnownHostsStore::new(Arc::new(fero_core::traits::MemoryStorage::new())),
            Arc::new(CountingPolicy::new(false)),
        )
        .await
        .unwrap_err();
        assert!(err.is_transient(), "{err}");
    });
}
