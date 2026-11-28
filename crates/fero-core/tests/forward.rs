// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Port forwarding through a real OpenSSH server: remote forwards
//! (`tcpip-forward`), and a SOCKS proxy over `direct-tcpip` tunnels, as an
//! application would wire them up.

mod support;

use std::time::Duration;

use fero_core::Error;
use fero_core::forward::{pump, socks_accept};
use support::{Sshd, SshdOptions, block_on};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const T: Duration = Duration::from_secs(20);

/// An echo server on 127.0.0.1; returns its port.
async fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// Send `msg`, read the same number of bytes back.
async fn round_trip(s: &mut TcpStream, msg: &[u8]) -> Vec<u8> {
    s.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    timeout(T, s.read_exact(&mut buf))
        .await
        .expect("no reply")
        .unwrap();
    buf
}

#[test]
fn remote_forward_passes_connections_back() {
    let Some(d) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let session = d.connect_authenticated().await;
        // Port 0: the server picks one and says which.
        let mut fwd = session
            .request_remote_forward("127.0.0.1", 0)
            .await
            .unwrap_or_else(|e| panic!("tcpip-forward: {e}\n{}", d.log()));
        let port = fwd.port();
        assert_ne!(port, 0);
        assert_eq!(fwd.address(), "127.0.0.1");

        // Someone connects to the server's port (the server is local here).
        let client = tokio::spawn(async move {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            round_trip(&mut c, b"hello through -R").await
        });
        let mut conn = timeout(T, fwd.accept())
            .await
            .expect("no forwarded connection")
            .expect("session closed");
        assert_eq!(conn.originator_address, "127.0.0.1");
        assert_ne!(conn.originator_port, 0);
        // The application connects it to the target; here an echo server.
        let echo = echo_server().await;
        let mut target = TcpStream::connect(("127.0.0.1", echo)).await.unwrap();
        let p = tokio::spawn(async move { pump(&mut conn.stream, &mut target).await });
        assert_eq!(client.await.unwrap(), b"hello through -R");
        p.abort();

        // Cancelling makes the server stop listening.
        session.cancel_remote_forward(fwd).await.unwrap();
        let deadline = tokio::time::Instant::now() + T;
        while TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "port {port} still open after cancel"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
}

#[test]
fn remote_forward_fixed_port_and_unrequested_connections() {
    let Some(d) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let session = d.connect_authenticated().await;
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let fwd = session
            .request_remote_forward("127.0.0.1", free)
            .await
            .unwrap_or_else(|e| panic!("tcpip-forward {free}: {e}\n{}", d.log()));
        assert_eq!(fwd.port(), free);

        // The same port again: OpenSSH refuses it, as a clear error.
        // Win32-OpenSSH accepts the duplicate; nothing to check there.
        match session.request_remote_forward("127.0.0.1", free).await {
            Err(err) => {
                assert!(matches!(err, Error::ForwardRefused { .. }), "{err}");
                assert!(err.to_string().contains(&free.to_string()), "{err}");
            }
            Ok(second) => {
                assert!(
                    std::env::consts::OS == "windows",
                    "a second forward on {free} was accepted"
                );
                drop(second);
            }
        }

        // Dropped without cancelling: the server still listens, but its
        // connections are refused on this side and closed.
        drop(fwd);
        let mut c = TcpStream::connect(("127.0.0.1", free)).await.unwrap();
        let _ = c.write_all(b"anyone?").await;
        let mut buf = [0u8; 8];
        let read = timeout(T, c.read(&mut buf))
            .await
            .expect("an unrequested connection was not closed");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

        // The session is still fine.
        assert_eq!(
            session.exec("echo still-here").await.unwrap().exit_status,
            Some(0)
        );
    });
}

#[test]
fn remote_forward_refused_by_server() {
    let Some(d) = Sshd::start(SshdOptions {
        extra_config: "AllowTcpForwarding local",
        ..SshdOptions::default()
    }) else {
        return;
    };
    block_on(async {
        let session = d.connect_authenticated().await;
        let err = session
            .request_remote_forward("localhost", 0)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ForwardRefused { .. }), "{err}");
        assert!(
            err.to_string().contains("refused to listen on localhost"),
            "{err}"
        );
        // Local forwarding is still allowed.
        let echo = echo_server().await;
        let mut t = session
            .open_tunnel_from("127.0.0.1", echo, "127.0.0.1", 5555)
            .await
            .unwrap();
        t.write_all(b"x").await.unwrap();
        let mut b = [0u8; 1];
        timeout(T, t.read_exact(&mut b)).await.unwrap().unwrap();
        assert_eq!(&b, b"x");
    });
}

#[test]
fn socks_proxy_over_tunnels() {
    let Some(d) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let session = std::sync::Arc::new(d.connect_authenticated().await);
        let echo = echo_server().await;

        // What an application does for `ssh -D`: listen, read the SOCKS
        // request, open a tunnel from the server, reply, pump.
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let s = session.clone();
        tokio::spawn(async move {
            while let Ok((mut c, peer)) = proxy.accept().await {
                let s = s.clone();
                tokio::spawn(async move {
                    let Ok(req) = socks_accept(&mut c).await else {
                        return;
                    };
                    let tunnel = s
                        .open_tunnel_from(&req.host, req.port, &peer.ip().to_string(), peer.port())
                        .await;
                    let _ = req.reply(&mut c, tunnel.is_ok()).await;
                    if let Ok(mut t) = tunnel {
                        let _ = pump(&mut c, &mut t).await;
                    }
                });
            }
        });

        // SOCKS 5 by name: "localhost" is resolved by the server.
        // Win32-OpenSSH tries only ::1 for it and the echo server is on
        // 127.0.0.1, so there the name is the address in text form.
        let name: &[u8] = if std::env::consts::OS == "windows" {
            b"127.0.0.1"
        } else {
            b"localhost"
        };
        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let mut req = vec![5, 1, 0, 5, 1, 0, 3, u8::try_from(name.len()).unwrap()];
        req.extend_from_slice(name);
        req.extend_from_slice(&echo.to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut reply = [0u8; 12];
        timeout(T, c.read_exact(&mut reply)).await.unwrap().unwrap();
        assert_eq!(reply[..4], [5, 0, 5, 0], "{reply:?}");
        assert_eq!(round_trip(&mut c, b"via socks5").await, b"via socks5");

        // SOCKS 4 to a closed port: the tunnel fails and the client is told
        // (or, on servers that confirm first, the connection just ends).
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let mut req = vec![4, 1];
        req.extend_from_slice(&closed.to_be_bytes());
        req.extend_from_slice(&[127, 0, 0, 1, 0]);
        c.write_all(&req).await.unwrap();
        let mut reply = [0u8; 8];
        timeout(T, c.read_exact(&mut reply)).await.unwrap().unwrap();
        if reply[1] == 0x5a {
            let mut b = [0u8; 1];
            let r = timeout(T, c.read(&mut b)).await.unwrap();
            assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
        } else {
            assert_eq!(reply[1], 0x5b, "{reply:?}");
        }
    });
}
