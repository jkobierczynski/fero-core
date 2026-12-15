// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Port forwarding: the saved forward model, the SOCKS protocol for
//! dynamic forwards, and copying between two streams.
//!
//! This crate opens no sockets itself. For a local or dynamic forward the
//! application listens and accepts; for each connection it calls
//! [`Session::open_tunnel_from`](crate::ssh::Session::open_tunnel_from)
//! (after [`socks_accept`] for a dynamic forward) and [`pump`]s the two
//! together. For a remote forward,
//! [`Session::request_remote_forward`](crate::ssh::Session::request_remote_forward)
//! asks the server to listen; each connection arrives as a
//! [`ForwardedConnection`](crate::ssh::ForwardedConnection) and the
//! application connects it to the target through its
//! [`Connector`](crate::traits::Connector). A remote SOCKS forward
//! ([`Forward::RemoteDynamic`], `ssh -R port` on its own) is a remote
//! forward whose connections start with a SOCKS request: read it with
//! [`socks_accept`] on the forwarded channel, connect from here, and
//! answer with [`SocksRequest::reply`].

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The most forwards one profile may have.
pub const MAX_FORWARDS: usize = 32;

/// Default listen address of local and dynamic forwards: this computer
/// only.
pub const LOCAL_DEFAULT_BIND: &str = "127.0.0.1";

/// Default listen address of remote forwards: the server's loopback only.
pub const REMOTE_DEFAULT_BIND: &str = "localhost";

fn local_bind() -> String {
    LOCAL_DEFAULT_BIND.to_owned()
}

fn remote_bind() -> String {
    REMOTE_DEFAULT_BIND.to_owned()
}

/// Which way a forward goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ForwardKind {
    /// Listen here, connect from the server (`ssh -L`).
    Local,
    /// Listen on the server, connect from here (`ssh -R`). Also the
    /// kind of a remote SOCKS forward ([`Forward::RemoteDynamic`]).
    Remote,
    /// Listen here as a SOCKS proxy; each connection goes where the
    /// client asks, from the server (`ssh -D`).
    Dynamic,
}

impl ForwardKind {
    /// The `ssh` option letter: `L`, `R` or `D`.
    #[must_use]
    pub fn letter(self) -> char {
        match self {
            ForwardKind::Local => 'L',
            ForwardKind::Remote => 'R',
            ForwardKind::Dynamic => 'D',
        }
    }

    /// `local`, `remote` or `SOCKS`, for display.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            ForwardKind::Local => "local",
            ForwardKind::Remote => "remote",
            ForwardKind::Dynamic => "SOCKS",
        }
    }
}

/// One port forward of a profile.
///
/// In a profile file:
///
/// ```toml
/// forwards = [
///   { type = "local", bind_port = 8080, host = "db.internal", port = 5432 },
///   { type = "remote", bind_port = 9000, host = "127.0.0.1", port = 3000 },
///   { type = "dynamic", bind_port = 1080 },
///   { type = "remote-dynamic", bind_port = 1080 },
/// ]
/// ```
///
/// `bind_address` defaults to [`LOCAL_DEFAULT_BIND`] for local and dynamic
/// forwards and to [`REMOTE_DEFAULT_BIND`] for remote ones (SOCKS too), so nothing
/// listens beyond the loopback interface unless asked to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Forward {
    /// Listen on `bind_address:bind_port` here; each connection is opened
    /// from the server to `host:port`.
    Local {
        /// Local address to listen on: an IP address, `localhost`, or `*`
        /// for all interfaces.
        #[serde(default = "local_bind")]
        bind_address: String,
        /// Local port.
        bind_port: u16,
        /// Destination, as the server resolves it.
        host: String,
        /// Destination port.
        port: u16,
    },
    /// Ask the server to listen on `bind_address:bind_port`; each
    /// connection is opened from here to `host:port`.
    Remote {
        /// Address on the server; the server's `GatewayPorts` setting
        /// decides whether anything but loopback is allowed.
        #[serde(default = "remote_bind")]
        bind_address: String,
        /// Port on the server; 0 lets the server choose.
        bind_port: u16,
        /// Destination, as this computer resolves it.
        host: String,
        /// Destination port.
        port: u16,
    },
    /// A SOCKS 4/4a/5 proxy on `bind_address:bind_port` here.
    Dynamic {
        /// Local address to listen on, as for [`Forward::Local`].
        #[serde(default = "local_bind")]
        bind_address: String,
        /// Local port.
        bind_port: u16,
    },
    /// A SOCKS 4/4a/5 proxy the server listens on at
    /// `bind_address:bind_port` (`ssh -R port`, OpenSSH 7.6 and later);
    /// each connection goes where its client asks, from here. Its
    /// [`kind`](Forward::kind) is [`ForwardKind::Remote`] and it has no
    /// [`target`](Forward::target).
    RemoteDynamic {
        /// Address on the server, as for [`Forward::Remote`].
        #[serde(default = "remote_bind")]
        bind_address: String,
        /// Port on the server; 0 lets the server choose.
        bind_port: u16,
    },
}

/// Why a forward is not usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ForwardError {
    /// The text could not be read as a forward.
    #[error("expected {0}")]
    Syntax(&'static str),
    /// A port is 0 or not a number.
    #[error("the port must be between 1 and 65535")]
    InvalidPort,
    /// The destination host is empty or contains spaces or control
    /// characters.
    #[error("the destination host is not valid")]
    InvalidHost,
    /// The listen address is not an IP address, `localhost` or `*`.
    #[error("the listen address must be an IP address, localhost or *")]
    InvalidBindAddress,
}

impl Forward {
    /// Which way this forward goes.
    #[must_use]
    pub fn kind(&self) -> ForwardKind {
        match self {
            Forward::Local { .. } => ForwardKind::Local,
            Forward::Remote { .. } | Forward::RemoteDynamic { .. } => ForwardKind::Remote,
            Forward::Dynamic { .. } => ForwardKind::Dynamic,
        }
    }

    /// Whether connections say where they go with a SOCKS request: a
    /// dynamic forward here or a remote SOCKS forward on the server.
    #[must_use]
    pub fn is_socks(&self) -> bool {
        matches!(
            self,
            Forward::Dynamic { .. } | Forward::RemoteDynamic { .. }
        )
    }

    /// Where it listens: address and port.
    #[must_use]
    pub fn listen(&self) -> (&str, u16) {
        match self {
            Forward::Local {
                bind_address,
                bind_port,
                ..
            }
            | Forward::Remote {
                bind_address,
                bind_port,
                ..
            }
            | Forward::Dynamic {
                bind_address,
                bind_port,
            }
            | Forward::RemoteDynamic {
                bind_address,
                bind_port,
            } => (bind_address.trim(), *bind_port),
        }
    }

    /// Where connections go; `None` for a SOCKS forward (see
    /// [`Forward::is_socks`]).
    #[must_use]
    pub fn target(&self) -> Option<(&str, u16)> {
        match self {
            Forward::Local { host, port, .. } | Forward::Remote { host, port, .. } => {
                Some((host.trim(), *port))
            }
            Forward::Dynamic { .. } | Forward::RemoteDynamic { .. } => None,
        }
    }

    /// Whether it only listens on a loopback interface (this computer, or
    /// the server itself for a remote forward).
    #[must_use]
    pub fn is_loopback_only(&self) -> bool {
        let (addr, _) = self.listen();
        addr.eq_ignore_ascii_case("localhost")
            || addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    /// Parse `ssh`-style text: `[bind_address:]port:host:hostport` for a
    /// local or remote forward, `[bind_address:]port` for a dynamic one.
    /// A remote forward given as `[bind_address:]port` alone is a remote
    /// SOCKS forward ([`Forward::RemoteDynamic`]), as in OpenSSH.
    /// IPv6 addresses go in brackets (`[::1]:8080:[fd00::5]:80`). The
    /// result is validated.
    ///
    /// # Errors
    /// [`ForwardError`] if the text does not fit or a value is invalid.
    pub fn parse(kind: ForwardKind, text: &str) -> Result<Self, ForwardError> {
        let parts = split_spec(text.trim())?;
        let port = |s: &str| s.parse::<u16>().map_err(|_| ForwardError::InvalidPort);
        let default_bind = || match kind {
            ForwardKind::Remote => remote_bind(),
            _ => local_bind(),
        };
        let forward = match (kind, parts.as_slice()) {
            (ForwardKind::Dynamic, [p]) => Forward::Dynamic {
                bind_address: default_bind(),
                bind_port: port(p)?,
            },
            (ForwardKind::Dynamic, [b, p]) => Forward::Dynamic {
                bind_address: (*b).to_owned(),
                bind_port: port(p)?,
            },
            (ForwardKind::Dynamic, _) => return Err(ForwardError::Syntax("[address:]port")),
            (ForwardKind::Remote, [p]) => Forward::RemoteDynamic {
                bind_address: default_bind(),
                bind_port: port(p)?,
            },
            (ForwardKind::Remote, [b, p]) => Forward::RemoteDynamic {
                bind_address: (*b).to_owned(),
                bind_port: port(p)?,
            },
            (_, [bp, h, p]) => Self::with_target(kind, default_bind(), port(bp)?, h, port(p)?),
            (_, [b, bp, h, p]) => Self::with_target(kind, (*b).to_owned(), port(bp)?, h, port(p)?),
            (ForwardKind::Remote, _) => {
                return Err(ForwardError::Syntax("[address:]port[:host:port]"));
            }
            _ => return Err(ForwardError::Syntax("[address:]port:host:port")),
        };
        forward.validate()?;
        Ok(forward)
    }

    fn with_target(kind: ForwardKind, bind: String, bind_port: u16, host: &str, port: u16) -> Self {
        let host = host.to_owned();
        if kind == ForwardKind::Remote {
            Forward::Remote {
                bind_address: bind,
                bind_port,
                host,
                port,
            }
        } else {
            Forward::Local {
                bind_address: bind,
                bind_port,
                host,
                port,
            }
        }
    }

    /// The `ssh`-style text [`Forward::parse`] reads, with the listen
    /// address left out when it is the default.
    #[must_use]
    pub fn spec(&self) -> String {
        let (addr, bind_port) = self.listen();
        let default = match self.kind() {
            ForwardKind::Remote => REMOTE_DEFAULT_BIND,
            _ => LOCAL_DEFAULT_BIND,
        };
        let mut out = String::new();
        if addr != default {
            out.push_str(&bracket(addr));
            out.push(':');
        }
        out.push_str(&bind_port.to_string());
        if let Some((host, port)) = self.target() {
            out.push_str(&format!(":{}:{port}", bracket(host)));
        }
        out
    }

    /// Check the ports, the destination and the listen address.
    ///
    /// # Errors
    /// The first problem found.
    pub fn validate(&self) -> Result<(), ForwardError> {
        let (addr, bind_port) = self.listen();
        // A remote forward may let the server pick its port.
        if bind_port == 0 && self.kind() != ForwardKind::Remote {
            return Err(ForwardError::InvalidPort);
        }
        if let Some((host, port)) = self.target() {
            if port == 0 {
                return Err(ForwardError::InvalidPort);
            }
            if !valid_host(host) {
                return Err(ForwardError::InvalidHost);
            }
        }
        let addr_ok = match self.kind() {
            // The server reads this one; it may be a name.
            ForwardKind::Remote => addr == "*" || valid_host(addr),
            _ => {
                addr == "*"
                    || addr.eq_ignore_ascii_case("localhost")
                    || addr.parse::<IpAddr>().is_ok()
            }
        };
        if !addr_ok {
            return Err(ForwardError::InvalidBindAddress);
        }
        Ok(())
    }
}

impl fmt::Display for Forward {
    /// `local 127.0.0.1:8080 -> db:5432`, `remote localhost:9000 ->
    /// 127.0.0.1:3000`, `SOCKS 127.0.0.1:1080` or `remote SOCKS
    /// localhost:1080`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (addr, port) = self.listen();
        let label = match self {
            Forward::RemoteDynamic { .. } => "remote SOCKS",
            _ => self.kind().label(),
        };
        write!(f, "{label} {}:{port}", bracket(addr))?;
        if let Some((host, port)) = self.target() {
            write!(f, " -> {}:{port}", bracket(host))?;
        }
        Ok(())
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty() && !host.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `[v6]` for an address with colons, else as is.
fn bracket(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Split on `:`, keeping `[...]` together (brackets removed).
fn split_spec(text: &str) -> Result<Vec<&str>, ForwardError> {
    let mut parts = Vec::new();
    let mut rest = text;
    loop {
        if let Some(inner) = rest.strip_prefix('[') {
            let (addr, tail) = inner
                .split_once(']')
                .ok_or(ForwardError::Syntax("a closing ]"))?;
            parts.push(addr);
            match tail.strip_prefix(':') {
                Some(t) => rest = t,
                None if tail.is_empty() => return Ok(parts),
                None => return Err(ForwardError::Syntax(": after ]")),
            }
        } else {
            match rest.split_once(':') {
                Some((part, tail)) => {
                    parts.push(part);
                    rest = tail;
                }
                None => {
                    parts.push(rest);
                    return Ok(parts);
                }
            }
        }
    }
}

/// Copy both ways between `a` and `b` until both sides have finished, and
/// return the bytes sent from `a` to `b` and from `b` to `a`.
///
/// # Errors
/// The first I/O error from either side.
pub async fn pump<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    tokio::io::copy_bidirectional(a, b).await
}

/// SOCKS protocol version of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SocksVersion {
    /// SOCKS 4 or 4a.
    V4,
    /// SOCKS 5.
    V5,
}

/// A SOCKS `CONNECT` request read by [`socks_accept`]. Answer it with
/// [`SocksRequest::reply`] once the tunnel is open (or has failed).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SocksRequest {
    /// Destination host: a name or an IP address.
    pub host: String,
    /// Destination port.
    pub port: u16,
    /// The protocol version, for the reply.
    pub version: SocksVersion,
}

/// A SOCKS client sent something this proxy does not support. A refusal
/// has already been sent where the protocol has one.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SocksError {
    /// Reading or writing failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Not SOCKS 4 or 5.
    #[error("not a SOCKS request")]
    NotSocks,
    /// The client requires authentication; only "no authentication" is
    /// offered.
    #[error("the SOCKS client wants authentication, which is not offered")]
    AuthRequired,
    /// Not a `CONNECT` request (`BIND`, `UDP ASSOCIATE`).
    #[error("only SOCKS CONNECT is supported")]
    UnsupportedCommand,
    /// An address type or field that is not valid.
    #[error("invalid SOCKS request")]
    Invalid,
}

/// SOCKS 5 reply codes used here.
const S5_OK: u8 = 0x00;
const S5_FAILURE: u8 = 0x01;
const S5_CMD_UNSUPPORTED: u8 = 0x07;
const S5_ATYP_UNSUPPORTED: u8 = 0x08;

/// Read a SOCKS 4, 4a or 5 `CONNECT` request from a client (the server
/// side of the handshake). Only "no authentication" is offered. Answer
/// with [`SocksRequest::reply`].
///
/// # Errors
/// [`SocksError`] if the request is not supported; the client has then
/// been told where the protocol allows it.
pub async fn socks_accept<S>(stream: &mut S) -> Result<SocksRequest, SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    match stream.read_u8().await? {
        4 => socks4(stream).await,
        5 => socks5(stream).await,
        _ => Err(SocksError::NotSocks),
    }
}

async fn socks4<S>(stream: &mut S) -> Result<SocksRequest, SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let cmd = stream.read_u8().await?;
    let port = stream.read_u16().await?;
    let mut ip = [0u8; 4];
    stream.read_exact(&mut ip).await?;
    // The user id is ignored.
    read_cstr(stream).await?;
    if cmd != 1 {
        socks4_reply(stream, false).await?;
        return Err(SocksError::UnsupportedCommand);
    }
    // 4a: 0.0.0.x (x != 0) means a host name follows.
    let host = if ip[..3] == [0, 0, 0] && ip[3] != 0 {
        let name = read_cstr(stream).await?;
        String::from_utf8(name).map_err(|_| SocksError::Invalid)?
    } else {
        Ipv4Addr::from(ip).to_string()
    };
    if !valid_host(&host) || port == 0 {
        socks4_reply(stream, false).await?;
        return Err(SocksError::Invalid);
    }
    Ok(SocksRequest {
        host,
        port,
        version: SocksVersion::V4,
    })
}

/// A NUL-terminated field of at most 255 bytes.
async fn read_cstr<S>(stream: &mut S) -> Result<Vec<u8>, SocksError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut out = Vec::new();
    loop {
        match stream.read_u8().await? {
            0 => return Ok(out),
            _ if out.len() >= 255 => return Err(SocksError::Invalid),
            b => out.push(b),
        }
    }
}

async fn socks4_reply<S>(stream: &mut S, ok: bool) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    let code = if ok { 0x5a } else { 0x5b };
    stream.write_all(&[0, code, 0, 0, 0, 0, 0, 0]).await?;
    stream.flush().await
}

async fn socks5<S>(stream: &mut S) -> Result<SocksRequest, SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let n = stream.read_u8().await?;
    let mut methods = vec![0u8; usize::from(n)];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xff]).await?;
        stream.flush().await?;
        return Err(SocksError::AuthRequired);
    }
    stream.write_all(&[5, 0]).await?;
    stream.flush().await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    let [ver, cmd, _reserved, atyp] = head;
    if ver != 5 {
        return Err(SocksError::Invalid);
    }
    let host = match atyp {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let len = stream.read_u8().await?;
            let mut name = vec![0u8; usize::from(len)];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).unwrap_or_default()
        }
        4 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            socks5_reply(stream, S5_ATYP_UNSUPPORTED).await?;
            return Err(SocksError::Invalid);
        }
    };
    let port = stream.read_u16().await?;
    if cmd != 1 {
        socks5_reply(stream, S5_CMD_UNSUPPORTED).await?;
        return Err(SocksError::UnsupportedCommand);
    }
    if !valid_host(&host) || port == 0 {
        socks5_reply(stream, S5_FAILURE).await?;
        return Err(SocksError::Invalid);
    }
    Ok(SocksRequest {
        host,
        port,
        version: SocksVersion::V5,
    })
}

async fn socks5_reply<S>(stream: &mut S, code: u8) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    // The bound address is not reported (0.0.0.0:0), as OpenSSH does.
    stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    stream.flush().await
}

impl SocksRequest {
    /// Tell the client whether the connection is open. After a success,
    /// [`pump`] the client and the tunnel together.
    ///
    /// # Errors
    /// Writing to the client failed.
    pub async fn reply<S>(&self, stream: &mut S, ok: bool) -> std::io::Result<()>
    where
        S: AsyncWrite + Unpin + ?Sized,
    {
        match self.version {
            SocksVersion::V4 => socks4_reply(stream, ok).await,
            SocksVersion::V5 => socks5_reply(stream, if ok { S5_OK } else { S5_FAILURE }).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    fn run<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn parse_and_spec_round_trip() {
        let l = Forward::parse(ForwardKind::Local, "8080:db.internal:5432").unwrap();
        assert_eq!(
            l,
            Forward::Local {
                bind_address: "127.0.0.1".into(),
                bind_port: 8080,
                host: "db.internal".into(),
                port: 5432
            }
        );
        assert_eq!(l.spec(), "8080:db.internal:5432");
        assert_eq!(l.to_string(), "local 127.0.0.1:8080 -> db.internal:5432");
        assert!(l.is_loopback_only());

        let l6 = Forward::parse(ForwardKind::Local, "[::1]:8080:[fd00::5]:80").unwrap();
        assert_eq!(l6.listen(), ("::1", 8080));
        assert_eq!(l6.target(), Some(("fd00::5", 80)));
        assert_eq!(l6.spec(), "[::1]:8080:[fd00::5]:80");
        assert!(l6.is_loopback_only());

        let all = Forward::parse(ForwardKind::Local, "*:8080:db:5432").unwrap();
        assert!(!all.is_loopback_only());
        let lan = Forward::parse(ForwardKind::Local, "192.168.1.5:8080:db:5432").unwrap();
        assert!(!lan.is_loopback_only());

        let r = Forward::parse(ForwardKind::Remote, "9000:127.0.0.1:3000").unwrap();
        assert_eq!(r.listen(), ("localhost", 9000));
        assert_eq!(r.spec(), "9000:127.0.0.1:3000");
        assert_eq!(r.to_string(), "remote localhost:9000 -> 127.0.0.1:3000");
        assert!(r.is_loopback_only());
        // The server may pick the port.
        assert_eq!(
            Forward::parse(ForwardKind::Remote, "0:127.0.0.1:3000")
                .unwrap()
                .listen(),
            ("localhost", 0)
        );

        let rd = Forward::parse(ForwardKind::Remote, "1080").unwrap();
        assert_eq!(
            rd,
            Forward::RemoteDynamic {
                bind_address: "localhost".into(),
                bind_port: 1080
            }
        );
        assert_eq!(rd.kind(), ForwardKind::Remote);
        assert!(rd.is_socks());
        assert_eq!(rd.target(), None);
        assert_eq!(rd.spec(), "1080");
        assert_eq!(rd.to_string(), "remote SOCKS localhost:1080");
        assert!(rd.is_loopback_only());
        let rd_all = Forward::parse(ForwardKind::Remote, "*:1080").unwrap();
        assert_eq!(rd_all.listen(), ("*", 1080));
        assert_eq!(rd_all.spec(), "*:1080");
        assert!(!rd_all.is_loopback_only());
        assert_eq!(
            Forward::parse(ForwardKind::Remote, "0").unwrap().listen(),
            ("localhost", 0)
        );
        assert!(!r.is_socks());

        let d = Forward::parse(ForwardKind::Dynamic, "1080").unwrap();
        assert_eq!(d.to_string(), "SOCKS 127.0.0.1:1080");
        assert_eq!(d.target(), None);
        assert_eq!(d.spec(), "1080");
        assert_eq!(
            Forward::parse(ForwardKind::Dynamic, "localhost:1080")
                .unwrap()
                .spec(),
            "localhost:1080"
        );
    }

    #[test]
    fn parse_refuses_bad_input() {
        use ForwardError as E;
        use ForwardKind::{Dynamic, Local, Remote};
        assert_eq!(
            Forward::parse(Local, "8080"),
            Err(E::Syntax("[address:]port:host:port"))
        );
        assert_eq!(
            Forward::parse(Local, "a:b:c:d:e"),
            Err(E::Syntax("[address:]port:host:port"))
        );
        assert_eq!(
            Forward::parse(Dynamic, "1:2:3"),
            Err(E::Syntax("[address:]port"))
        );
        assert_eq!(Forward::parse(Local, "0:db:5432"), Err(E::InvalidPort));
        assert_eq!(Forward::parse(Local, "8080:db:0"), Err(E::InvalidPort));
        assert_eq!(Forward::parse(Local, "70000:db:1"), Err(E::InvalidPort));
        assert_eq!(Forward::parse(Dynamic, "0"), Err(E::InvalidPort));
        assert_eq!(
            Forward::parse(Remote, "a:b:c:d:e"),
            Err(E::Syntax("[address:]port[:host:port]"))
        );
        assert_eq!(Forward::parse(Remote, "a:b:c"), Err(E::InvalidPort));
        assert_eq!(
            Forward::parse(Remote, "8080:db:5432"),
            Ok(Forward::Remote {
                bind_address: "localhost".into(),
                bind_port: 8080,
                host: "db".into(),
                port: 5432,
            })
        );
        assert_eq!(Forward::parse(Remote, "x"), Err(E::InvalidPort));
        assert_eq!(
            Forward::parse(Remote, "d b:1080"),
            Err(E::InvalidBindAddress)
        );
        assert_eq!(Forward::parse(Local, "8080::5432"), Err(E::InvalidHost));
        assert_eq!(Forward::parse(Local, "8080:d b:5432"), Err(E::InvalidHost));
        assert_eq!(
            Forward::parse(Local, "8080:db\u{1b}:5432"),
            Err(E::InvalidHost)
        );
        // Locally only addresses: names are not resolved for listening.
        assert_eq!(
            Forward::parse(Local, "example.com:8080:db:1"),
            Err(E::InvalidBindAddress)
        );
        // The server resolves a remote listen name.
        assert!(Forward::parse(Remote, "gw.lan:9000:127.0.0.1:1").is_ok());
        assert_eq!(
            Forward::parse(Local, "[::1:8080:db:1"),
            Err(E::Syntax("a closing ]"))
        );
    }

    #[test]
    fn toml_defaults_to_loopback() {
        #[derive(Deserialize, Serialize)]
        struct F {
            forwards: Vec<Forward>,
        }
        let f: F = toml::from_str(
            r#"forwards = [
                { type = "local", bind_port = 8080, host = "db", port = 5432 },
                { type = "remote", bind_port = 9000, host = "127.0.0.1", port = 3000 },
                { type = "dynamic", bind_port = 1080 },
                { type = "remote-dynamic", bind_port = 1081 },
            ]"#,
        )
        .unwrap();
        assert_eq!(f.forwards[0].listen(), ("127.0.0.1", 8080));
        assert_eq!(f.forwards[1].listen(), ("localhost", 9000));
        assert_eq!(f.forwards[2].listen(), ("127.0.0.1", 1080));
        assert_eq!(f.forwards[3].listen(), ("localhost", 1081));
        assert!(matches!(f.forwards[3], Forward::RemoteDynamic { .. }));
        let back: F = toml::from_str(&toml::to_string(&f).unwrap()).unwrap();
        assert_eq!(back.forwards, f.forwards);
    }

    /// Run `client` against `socks_accept` and return the request and
    /// everything the proxy wrote back.
    fn socks(client: &[u8]) -> (Result<SocksRequest, SocksError>, Vec<u8>) {
        run(async {
            let (mut c, mut s) = duplex(1024);
            c.write_all(client).await.unwrap();
            let req = socks_accept(&mut s).await;
            if let Ok(r) = &req {
                r.reply(&mut s, true).await.unwrap();
            }
            drop(s);
            let mut out = Vec::new();
            c.read_to_end(&mut out).await.unwrap();
            (req, out)
        })
    }

    #[test]
    fn socks5_connect_by_name_and_address() {
        let mut msg = vec![5, 1, 0, 5, 1, 0, 3, 11];
        msg.extend_from_slice(b"example.com");
        msg.extend_from_slice(&443u16.to_be_bytes());
        let (req, out) = socks(&msg);
        let req = req.unwrap();
        assert_eq!((req.host.as_str(), req.port), ("example.com", 443));
        assert_eq!(req.version, SocksVersion::V5);
        assert_eq!(out, [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);

        let (req, _) = socks(&[5, 2, 2, 0, 5, 1, 0, 1, 10, 0, 0, 7, 0, 22]);
        let req = req.unwrap();
        assert_eq!((req.host.as_str(), req.port), ("10.0.0.7", 22));

        let mut v6 = vec![5, 1, 0, 5, 1, 0, 4];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&80u16.to_be_bytes());
        assert_eq!(socks(&v6).0.unwrap().host, "::1");
    }

    #[test]
    fn socks5_refusals() {
        // Only username/password offered.
        let (req, out) = socks(&[5, 1, 2]);
        assert!(matches!(req, Err(SocksError::AuthRequired)));
        assert_eq!(out, [5, 0xff]);
        // BIND.
        let (req, out) = socks(&[5, 1, 0, 5, 2, 0, 1, 127, 0, 0, 1, 0, 80]);
        assert!(matches!(req, Err(SocksError::UnsupportedCommand)));
        assert_eq!(out[2..4], [5, S5_CMD_UNSUPPORTED]);
        // Unknown address type.
        let (req, out) = socks(&[5, 1, 0, 5, 1, 0, 9]);
        assert!(matches!(req, Err(SocksError::Invalid)));
        assert_eq!(out[2..4], [5, S5_ATYP_UNSUPPORTED]);
        // Port 0, and a name with a control character.
        assert!(matches!(
            socks(&[5, 1, 0, 5, 1, 0, 1, 1, 2, 3, 4, 0, 0]).0,
            Err(SocksError::Invalid)
        ));
        assert!(matches!(
            socks(&[5, 1, 0, 5, 1, 0, 3, 2, b'a', b'\n', 0, 80]).0,
            Err(SocksError::Invalid)
        ));
        // Not SOCKS at all (an HTTP request).
        assert!(matches!(
            socks(b"GET / HTTP/1.1\r\n").0,
            Err(SocksError::NotSocks)
        ));
    }

    #[test]
    fn socks4_and_4a() {
        let (req, out) = socks(&[4, 1, 0, 80, 192, 168, 0, 9, b'u', 0]);
        let req = req.unwrap();
        assert_eq!(
            (req.host.as_str(), req.port, req.version),
            ("192.168.0.9", 80, SocksVersion::V4)
        );
        assert_eq!(out, [0, 0x5a, 0, 0, 0, 0, 0, 0]);

        let mut a = vec![4, 1, 1, 187, 0, 0, 0, 1, 0];
        a.extend_from_slice(b"example.org\0");
        let req = socks(&a).0.unwrap();
        assert_eq!((req.host.as_str(), req.port), ("example.org", 443));

        let (req, out) = socks(&[4, 2, 0, 80, 1, 2, 3, 4, 0]);
        assert!(matches!(req, Err(SocksError::UnsupportedCommand)));
        assert_eq!(out, [0, 0x5b, 0, 0, 0, 0, 0, 0]);

        // An over-long user id.
        let mut long = vec![4, 1, 0, 80, 1, 2, 3, 4];
        long.extend(std::iter::repeat_n(b'x', 300));
        long.push(0);
        assert!(matches!(socks(&long).0, Err(SocksError::Invalid)));
    }

    #[test]
    fn pump_copies_both_ways() {
        run(async {
            let (mut a, mut a_far) = duplex(64);
            let (mut b, mut b_far) = duplex(64);
            let t = tokio::spawn(async move { pump(&mut a, &mut b).await });
            a_far.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            b_far.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            b_far.write_all(b"pong!").await.unwrap();
            let mut buf = [0u8; 5];
            a_far.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong!");
            drop(a_far);
            drop(b_far);
            assert_eq!(t.await.unwrap().unwrap(), (4, 5));
        });
    }
}
