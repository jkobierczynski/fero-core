// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Reaching an SSH server through a SOCKS 5 or HTTP proxy (ported from
//! FeroSSH).
//!
//! [`ProxyServer`] is the proxy a profile goes through, written as a URL
//! (`socks5://me@proxy.corp:1080`, `http://proxy.corp:3128`). A URL never
//! holds a password: the application asks for it.
//! [`ProxyServer::from_command`] reads the usual `ProxyCommand`s that only
//! run a proxy tool (`nc -X 5 -x proxy:1080 %h %p`, `ncat --proxy ...`,
//! `connect -S ...`), so they work without running a program.
//!
//! [`Client`] is the handshake: SOCKS 5 (RFC 1928) with no authentication
//! or a user name and password (RFC 1929), and HTTP `CONNECT` (RFC 9110,
//! section 9.3.6) with or without Basic authentication. It never does
//! I/O. [`Client::start`] gives the first bytes to send; then read exactly
//! [`Client::wants`] bytes, [`Client::feed`] them, send what it says to and
//! repeat until it says the tunnel is open or why it is not. Reading only
//! what it wants leaves the SSH server's first bytes in the socket;
//! [`Step::Open`] still hands back any that were fed with the reply.
//! [`handshake`] does this over an async stream.
//!
//! What the proxy sends is untrusted: everything is bounded (an HTTP reply
//! by [`MAX_HTTP_REPLY`]), and the proxy's own words only reach the user
//! cut to printable ASCII.

use std::fmt;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use zeroize::{Zeroize, Zeroizing};

use crate::ssh_config::parse_destination;

/// The most bytes an HTTP proxy's reply to `CONNECT` may take, headers
/// included.
pub const MAX_HTTP_REPLY: usize = 16 * 1024;

/// How much of an HTTP proxy's status line an error message keeps.
const MAX_STATUS_TEXT: usize = 120;

/// Which protocol the proxy speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// SOCKS 5; the proxy looks the host name up (as `socks5h`).
    Socks5,
    /// HTTP `CONNECT`.
    Http,
}

impl Kind {
    /// The port such a proxy listens on when none is given.
    pub fn default_port(self) -> u16 {
        match self {
            Kind::Socks5 => 1080,
            Kind::Http => 8080,
        }
    }

    /// Its name for people: `SOCKS 5` or `HTTP`.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Kind::Socks5 => "SOCKS 5",
            Kind::Http => "HTTP",
        }
    }

    /// The URL scheme: `socks5` or `http`.
    pub fn scheme(self) -> &'static str {
        match self {
            Kind::Socks5 => "socks5",
            Kind::Http => "http",
        }
    }
}

/// What to do after [`Client::start`] or [`Client::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send these bytes (possibly none), then read [`Client::wants`] more.
    Send(Vec<u8>),
    /// The tunnel is open: the SSH connection starts now. `rest` is what
    /// was fed after the proxy's reply, the server's first bytes.
    Open { rest: Vec<u8> },
    /// The proxy wants a user name and password, or refused the ones
    /// given.
    AuthFailed(String),
    /// Anything else that went wrong, worded for the user.
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// SOCKS 5: waiting for the method the proxy chose.
    Method,
    /// SOCKS 5: waiting for the answer to the user name and password.
    Auth,
    /// SOCKS 5: waiting for the reply to `CONNECT`.
    Reply,
    /// HTTP: reading the reply up to the empty line.
    Http,
    Done,
}

/// One handshake with a proxy, to reach `host`:`port` through it.
pub struct Client {
    kind: Kind,
    host: String,
    port: u16,
    /// The user name and its password, when the proxy wants a login.
    auth: Option<(String, Zeroizing<String>)>,
    state: State,
    buf: Vec<u8>,
    /// HTTP: how far [`Client::buf`] was searched for the empty line.
    scanned: usize,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.auth.as_ref().map(|(u, _)| u))
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Whether `host` can go in a request: a name or address without spaces
/// or control characters, which could otherwise add lines to an HTTP
/// request.
pub fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 255 && host.bytes().all(|b| b.is_ascii_graphic())
}

/// Printable ASCII of `bytes`, at most `max` characters, for messages.
fn printable(bytes: &[u8], max: usize) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '?'
            }
        })
        .take(max)
        .collect()
}

/// Standard Base64 with padding, for `Proxy-Authorization: Basic`.
pub fn base64(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                let six = (n >> (18 - 6 * i)) & 63;
                out.push(ABC.get(six as usize).copied().unwrap_or(b'A') as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// SOCKS 5 reply codes in words (RFC 1928, section 6).
fn socks_error(code: u8) -> &'static str {
    match code {
        1 => "a general failure",
        2 => "its rules do not allow this connection",
        3 => "the network is unreachable",
        4 => "the host is unreachable",
        5 => "the host refused the connection",
        6 => "the time to live ran out",
        7 => "it does not support CONNECT",
        8 => "it does not support this address type",
        _ => "an unknown error",
    }
}

impl Client {
    /// A handshake to reach `host`:`port` through a proxy of `kind`,
    /// logging in with `login` (a user name and its password) when given.
    /// `None` when `host` could not be sent ([`valid_host`]), or the user
    /// name could not: a control character, a colon for HTTP (Basic
    /// authentication cannot carry one), or for SOCKS 5 more than 255
    /// bytes in either.
    pub fn new(kind: Kind, host: &str, port: u16, login: Option<(&str, &str)>) -> Option<Self> {
        if !valid_host(host) || port == 0 {
            return None;
        }
        if let Some((name, word)) = login {
            let too_long = kind == Kind::Socks5 && (name.len() > 255 || word.len() > 255);
            let colon = kind == Kind::Http && name.contains(':');
            if name.is_empty() || too_long || colon || name.chars().any(char::is_control) {
                return None;
            }
        }
        Some(Self {
            kind,
            host: host.to_owned(),
            port,
            auth: login.map(|(name, word)| (name.to_owned(), Zeroizing::new(word.to_owned()))),
            state: State::Done,
            buf: Vec::new(),
            scanned: 0,
        })
    }

    /// The first bytes to send.
    pub fn start(&mut self) -> Vec<u8> {
        self.buf.clear();
        self.scanned = 0;
        match self.kind {
            Kind::Socks5 => {
                self.state = State::Method;
                if self.auth.is_none() {
                    vec![5, 1, 0]
                } else {
                    // Offer both: a proxy that needs none picks none.
                    vec![5, 2, 0, 2]
                }
            }
            Kind::Http => {
                self.state = State::Http;
                let target = match self.host.parse::<IpAddr>() {
                    Ok(IpAddr::V6(a)) => format!("[{a}]:{}", self.port),
                    _ => format!("{}:{}", self.host, self.port),
                };
                let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
                if let Some((name, word)) = &self.auth {
                    let mut pair = Vec::with_capacity(name.len() + word.len() + 1);
                    pair.extend_from_slice(name.as_bytes());
                    pair.push(b':');
                    pair.extend_from_slice(word.as_bytes());
                    req.push_str("Proxy-Authorization: Basic ");
                    req.push_str(&base64(&pair));
                    req.push_str("\r\n");
                    pair.zeroize();
                }
                req.push_str("\r\n");
                req.into_bytes()
            }
        }
    }

    /// How many more bytes to read before feeding: at least 1 while the
    /// handshake runs, 0 once it is over. Reading no more than this keeps
    /// the server's bytes out of the handshake.
    pub fn wants(&self) -> usize {
        let have = self.buf.len();
        let need = match self.state {
            State::Method | State::Auth => 2,
            State::Reply => match (self.buf.get(1), self.buf.get(3)) {
                // Not a success: the header says enough.
                (Some(&code), _) if code != 0 => 4,
                (_, None) => 4,
                (_, Some(1)) => 4 + 4 + 2,
                (_, Some(4)) => 4 + 16 + 2,
                (_, Some(3)) => match self.buf.get(4) {
                    None => 5,
                    Some(&len) => 5 + usize::from(len) + 2,
                },
                // An unknown address type: [`feed`] fails on it.
                (_, Some(_)) => 4,
            },
            // One byte at a time: the reply's end is the empty line.
            State::Http => have + 1,
            State::Done => have,
        };
        need.saturating_sub(have)
    }

    /// Takes bytes from the proxy. After [`Step::Open`],
    /// [`Step::AuthFailed`] or [`Step::Failed`] it is over and must not be
    /// fed again.
    pub fn feed(&mut self, data: &[u8]) -> Step {
        let mut sent = Vec::new();
        self.buf.extend_from_slice(data);
        loop {
            let step = match self.state {
                State::Done => return Step::Failed("The proxy handshake is over.".into()),
                State::Method => self.method(),
                State::Auth => self.auth(),
                State::Reply => self.reply(),
                State::Http => self.http(),
            };
            match step {
                // Need more bytes.
                None => return Step::Send(sent),
                Some(Step::Send(bytes)) => sent.extend(bytes),
                Some(done) => {
                    self.state = State::Done;
                    return done;
                }
            }
        }
    }

    /// The SOCKS 5 method choice.
    fn method(&mut self) -> Option<Step> {
        let [v, method] = *self.buf.get(..2)? else {
            return None;
        };
        if v != 5 {
            return Some(Step::Failed("The proxy does not speak SOCKS 5.".into()));
        }
        self.buf.drain(..2);
        match method {
            0 => Some(Step::Send(self.connect5())),
            2 if self.auth.is_some() => {
                self.state = State::Auth;
                let (name, word) = self.auth.as_ref()?;
                let mut out = Vec::with_capacity(3 + name.len() + word.len());
                out.push(1);
                out.push(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
                out.push(word.len() as u8);
                out.extend_from_slice(word.as_bytes());
                Some(Step::Send(out))
            }
            0xff if self.auth.is_none() => Some(Step::AuthFailed(
                "The SOCKS proxy wants a user name and password.".into(),
            )),
            _ => Some(Step::Failed(
                "The SOCKS proxy offers no login method FeroShell supports.".into(),
            )),
        }
    }

    /// The answer to the user name and password.
    fn auth(&mut self) -> Option<Step> {
        let [_, status] = *self.buf.get(..2)? else {
            return None;
        };
        self.buf.drain(..2);
        if status != 0 {
            return Some(Step::AuthFailed(
                "The SOCKS proxy refused the user name or password.".into(),
            ));
        }
        Some(Step::Send(self.connect5()))
    }

    /// The SOCKS 5 `CONNECT` request.
    fn connect5(&mut self) -> Vec<u8> {
        self.state = State::Reply;
        let mut out = vec![5, 1, 0];
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => {
                out.push(1);
                out.extend_from_slice(&a.octets());
            }
            Ok(IpAddr::V6(a)) => {
                out.push(4);
                out.extend_from_slice(&a.octets());
            }
            // The proxy looks the name up, as `socks5h` does: the PC may
            // not be able to.
            Err(_) => {
                out.push(3);
                out.push(self.host.len() as u8);
                out.extend_from_slice(self.host.as_bytes());
            }
        }
        out.extend_from_slice(&self.port.to_be_bytes());
        out
    }

    /// The reply to `CONNECT`.
    fn reply(&mut self) -> Option<Step> {
        let [v, code, _, atyp] = *self.buf.get(..4)? else {
            return None;
        };
        if v != 5 {
            return Some(Step::Failed(
                "The SOCKS proxy sent something that is not a SOCKS 5 reply.".into(),
            ));
        }
        if code != 0 {
            return Some(Step::Failed(format!(
                "The SOCKS proxy could not connect to {}:{}: {}.",
                self.host,
                self.port,
                socks_error(code)
            )));
        }
        let len = match atyp {
            1 => 4 + 4 + 2,
            4 => 4 + 16 + 2,
            3 => 5 + usize::from(*self.buf.get(4)?) + 2,
            _ => {
                return Some(Step::Failed(
                    "The SOCKS proxy sent a reply with an unknown address type.".into(),
                ));
            }
        };
        if self.buf.len() < len {
            return None;
        }
        Some(Step::Open {
            rest: self.buf.split_off(len),
        })
    }

    /// The HTTP proxy's reply, once its headers ended.
    fn http(&mut self) -> Option<Step> {
        // Only the new bytes are searched, from a little before them.
        let from = self.scanned.saturating_sub(3);
        self.scanned = self.buf.len();
        let tail = self.buf.get(from..).unwrap_or_default();
        let end = tail.iter().enumerate().find_map(|(i, &b)| {
            let seen = tail.get(..=i)?;
            // CR LF CR LF, or bare line feeds, as some proxies send.
            (b == b'\n' && (seen.ends_with(b"\r\n\r\n") || seen.ends_with(b"\n\n")))
                .then_some(from + i + 1)
        });
        let Some(end) = end else {
            if self.buf.len() > MAX_HTTP_REPLY {
                return Some(Step::Failed("The HTTP proxy's reply is too long.".into()));
            }
            return None;
        };
        if end > MAX_HTTP_REPLY {
            return Some(Step::Failed("The HTTP proxy's reply is too long.".into()));
        }
        let rest = self.buf.split_off(end);
        let line_end = self
            .buf
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(self.buf.len());
        let line = self.buf.get(..line_end).unwrap_or_default();
        let mut words = line.split(|&b| b == b' ').filter(|w| !w.is_empty());
        let version = words.next().unwrap_or_default();
        let code = words.next().unwrap_or_default();
        if !version.starts_with(b"HTTP/1.") || code.len() != 3 {
            return Some(Step::Failed(
                "The HTTP proxy sent something that is not an HTTP reply.".into(),
            ));
        }
        let text = printable(line, MAX_STATUS_TEXT);
        match code.first() {
            Some(b'2') => Some(Step::Open { rest }),
            _ if code == b"407" => Some(Step::AuthFailed(if self.auth.is_none() {
                format!("The HTTP proxy wants a user name and password ({text}).")
            } else {
                format!("The HTTP proxy refused the user name or password ({text}).")
            })),
            _ => Some(Step::Failed(format!(
                "The HTTP proxy could not connect to {}:{} ({text}).",
                self.host, self.port
            ))),
        }
    }
}

/// A proxy to go through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyServer {
    /// The protocol.
    pub kind: Kind,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// The user name to log in to the proxy with; its password is asked
    /// for. `None`: no login.
    pub user: Option<String>,
}

/// Whether `user` can be a proxy user name: one line, no `:` (which HTTP
/// Basic authentication cannot carry), no `@`, at most 255 bytes.
fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 255
        && !user.contains([':', '@', '/', '"', '#'])
        && !user.chars().any(|c| c.is_control() || c.is_whitespace())
}

impl ProxyServer {
    /// Parses `socks5://[user@]host[:port]` or `http://[user@]host[:port]`
    /// (`socks5h://` and `socks://` mean SOCKS 5 too); IPv6 addresses go
    /// in brackets. `None` for anything else, a password in the URL
    /// included.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (scheme, rest) = text.split_once("://")?;
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" | "socks" => Kind::Socks5,
            "http" => Kind::Http,
            _ => return None,
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.contains('/') {
            return None;
        }
        // `user:password@` would leave the password in a file.
        if rest
            .rsplit_once('@')
            .is_some_and(|(user, _)| !valid_user(user))
        {
            return None;
        }
        let (user, host, port) = parse_destination(rest)?;
        Some(Self {
            kind,
            host,
            port: port.unwrap_or(kind.default_port()),
            user,
        })
    }

    /// The proxy a `ProxyCommand` of a well-known proxy tool asks for,
    /// when the command does nothing else: OpenBSD `nc -X 5|connect -x
    /// host[:port] [-P user] %h %p`, `ncat --proxy host[:port]
    /// --proxy-type socks5|http %h %p` and `connect -S|-H host[:port] %h
    /// %p`. Programs may carry a path and `.exe`.
    pub fn from_command(argv: &[String]) -> Option<Self> {
        let (program, args) = argv.split_first()?;
        let name = program
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(program)
            .to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        // The destination comes last, as `%h %p`.
        let (opts, dest) = args.split_at(args.len().checked_sub(2)?);
        if dest != ["%h", "%p"] {
            return None;
        }
        let mut kind = None;
        let mut addr = None;
        let mut user = None;
        let mut it = opts.iter();
        match name {
            "nc" | "netcat" => {
                // Without -X, OpenBSD nc speaks SOCKS 5 to an -x proxy.
                kind = Some(Kind::Socks5);
                while let Some(opt) = it.next() {
                    match opt.as_str() {
                        "-X" => {
                            kind = match it.next()?.to_ascii_lowercase().as_str() {
                                "5" => Some(Kind::Socks5),
                                "connect" => Some(Kind::Http),
                                _ => return None,
                            };
                        }
                        "-x" => addr = Some(it.next()?.clone()),
                        "-P" => user = Some(it.next()?.clone()),
                        _ => return None,
                    }
                }
            }
            "ncat" => {
                while let Some(opt) = it.next() {
                    match opt.as_str() {
                        "--proxy" => addr = Some(it.next()?.clone()),
                        "--proxy-type" => {
                            kind = match it.next()?.to_ascii_lowercase().as_str() {
                                "socks5" => Some(Kind::Socks5),
                                "http" => Some(Kind::Http),
                                _ => return None,
                            };
                        }
                        _ => return None,
                    }
                }
                // ncat's default proxy type is HTTP.
                kind = kind.or(Some(Kind::Http));
            }
            "connect" => {
                while let Some(opt) = it.next() {
                    match opt.as_str() {
                        "-S" => {
                            kind = Some(Kind::Socks5);
                            addr = Some(it.next()?.clone());
                        }
                        "-H" => {
                            kind = Some(Kind::Http);
                            addr = Some(it.next()?.clone());
                        }
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
        let kind = kind?;
        let addr = addr?;
        // `connect` takes `user@host:port` itself.
        let (in_addr, host, port) = parse_destination(&addr)?;
        let user = user.or(in_addr);
        // A `%r` or other token is the command's to expand: leave it one.
        if user
            .as_deref()
            .is_some_and(|u| !valid_user(u) || u.contains('%'))
            || host.contains('%')
        {
            return None;
        }
        // Without a port, nc and ncat use the well-known ones: 1080 for
        // SOCKS, 3128 for HTTP. Leave `connect` without one to itself.
        let port = match (port, name, kind) {
            (Some(port), _, _) => port,
            (None, "connect", _) => return None,
            (None, _, Kind::Http) => 3128,
            (None, _, Kind::Socks5) => 1080,
        };
        Some(Self {
            kind,
            host,
            port,
            user,
        })
    }
}

impl fmt::Display for ProxyServer {
    /// The URL [`ProxyServer::parse`] reads back.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://", self.kind.scheme())?;
        if let Some(user) = &self.user {
            write!(f, "{user}@")?;
        }
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl ProxyServer {
    /// Whether the proxy can be used: a host [`Client::new`] can send, no
    /// port 0, a user name that fits.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_host(&self.host) && self.port != 0 && self.user.as_deref().is_none_or(valid_user)
    }

    /// The handshake to reach `host`:`port` through this proxy, with the
    /// password for [`ProxyServer::user`] (ignored without a user).
    #[must_use]
    pub fn client(&self, host: &str, port: u16, password: Option<&str>) -> Option<Client> {
        let login = self.user.as_deref().map(|u| (u, password.unwrap_or("")));
        Client::new(self.kind, host, port, login)
    }
}

impl serde::Serialize for ProxyServer {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for ProxyServer {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        ProxyServer::parse(&text).ok_or_else(|| {
            serde::de::Error::custom("not a proxy URL (socks5://[user@]host[:port] or http://...)")
        })
    }
}

/// Why [`handshake`] did not open a tunnel.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// The host or the proxy user name cannot be sent.
    #[error("the host or the proxy user name cannot be sent to a proxy")]
    Invalid,
    /// The proxy wants a (different) user name or password.
    #[error("{0}")]
    Auth(String),
    /// The proxy refused or failed.
    #[error("{0}")]
    Failed(String),
    /// Reading from or writing to the proxy failed.
    #[error("the proxy connection failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Run `client`'s handshake over `stream`, a connection to the proxy.
/// Returns the server's bytes that came with the proxy's reply (normally
/// none); after that `stream` carries the SSH connection.
///
/// # Errors
/// [`ProxyError`] when the proxy refuses, wants a login, or the stream
/// fails.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    mut client: Client,
) -> Result<Vec<u8>, ProxyError> {
    let first = Zeroizing::new(client.start());
    stream.write_all(&first).await?;
    stream.flush().await?;
    let mut buf = Zeroizing::new(vec![0u8; 512]);
    loop {
        let want = client.wants().clamp(1, buf.len());
        let chunk = buf.get_mut(..want).ok_or(ProxyError::Invalid)?;
        let n = stream.read(chunk).await?;
        if n == 0 {
            return Err(ProxyError::Failed(
                "The proxy closed the connection during the handshake.".into(),
            ));
        }
        match client.feed(buf.get(..n).unwrap_or_default()) {
            Step::Send(bytes) => {
                let bytes = Zeroizing::new(bytes);
                if !bytes.is_empty() {
                    stream.write_all(&bytes).await?;
                    stream.flush().await?;
                }
            }
            Step::Open { rest } => return Ok(rest),
            Step::AuthFailed(m) => return Err(ProxyError::Auth(m)),
            Step::Failed(m) => return Err(ProxyError::Failed(m)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Runs `c` against the proxy's reply bytes, reading what it wants
    /// at a time; returns what it sent and how it ended.
    fn run(c: &mut Client, mut proxy: &[u8]) -> (Vec<u8>, Step) {
        let mut sent = c.start();
        loop {
            let n = c.wants().min(proxy.len());
            assert!(c.wants() > 0);
            if n == 0 {
                return (sent, Step::Send(Vec::new()));
            }
            let (now, later) = proxy.split_at(n);
            proxy = later;
            match c.feed(now) {
                Step::Send(b) => sent.extend(b),
                done => return (sent, done),
            }
        }
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            ("Aladdin:open sesame", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        ] {
            assert_eq!(base64(plain.as_bytes()), coded);
        }
    }

    #[test]
    fn socks5_without_login_sends_the_name_for_the_proxy_to_look_up() {
        let mut c = Client::new(Kind::Socks5, "srv.example", 22, None).unwrap();
        let reply = [
            &[5, 0][..],
            &[5, 0, 0, 1, 10, 0, 0, 1, 0x1f, 0x90],
            b"SSH-2.0-x",
        ]
        .concat();
        let (sent, step) = run(&mut c, &reply);
        let mut want = vec![5, 1, 0, 5, 1, 0, 3, 11];
        want.extend_from_slice(b"srv.example");
        want.extend_from_slice(&[0, 22]);
        assert_eq!(sent, want);
        // Only what it wanted was read: the banner stays in the socket.
        assert_eq!(step, Step::Open { rest: Vec::new() });
    }

    #[test]
    fn socks5_with_login_and_addresses() {
        let mut c = Client::new(Kind::Socks5, "2001:db8::1", 2222, Some(("me", "pw"))).unwrap();
        let mut reply = vec![5, 2, 1, 0, 5, 0, 0, 3, 3];
        reply.extend_from_slice(b"abc");
        reply.extend_from_slice(&[0, 1]);
        let (sent, step) = run(&mut c, &reply);
        let mut want = vec![5, 2, 0, 2, 1, 2, b'm', b'e', 2, b'p', b'w', 5, 1, 0, 4];
        want.extend_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        want.extend_from_slice(&2222u16.to_be_bytes());
        assert_eq!(sent, want);
        assert_eq!(step, Step::Open { rest: Vec::new() });

        let mut c = Client::new(Kind::Socks5, "192.0.2.7", 22, None).unwrap();
        let start = c.start();
        assert_eq!(start, [5, 1, 0]);
        assert_eq!(
            c.feed(&[5, 0]),
            Step::Send(vec![5, 1, 0, 1, 192, 0, 2, 7, 0, 22])
        );
        // All at once, with the server's first bytes after the reply.
        let step = c.feed(&[
            5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'S',
        ]);
        assert_eq!(
            step,
            Step::Open {
                rest: b"S".to_vec()
            }
        );
    }

    #[test]
    fn socks5_refusals_are_worded() {
        let mut c = Client::new(Kind::Socks5, "h", 22, Some(("me", "bad"))).unwrap();
        let (_, step) = run(&mut c, &[5, 2, 1, 1]);
        assert!(
            matches!(step, Step::AuthFailed(ref t) if t.contains("refused")),
            "{step:?}"
        );

        let mut c = Client::new(Kind::Socks5, "h", 22, None).unwrap();
        let (_, step) = run(&mut c, &[5, 0xff]);
        assert!(matches!(step, Step::AuthFailed(_)), "{step:?}");

        let mut c = Client::new(Kind::Socks5, "h", 22, None).unwrap();
        let (_, step) = run(&mut c, &[5, 0, 5, 5, 0, 1]);
        assert_eq!(
            step,
            Step::Failed(
                "The SOCKS proxy could not connect to h:22: the host refused the connection."
                    .into()
            )
        );

        let mut c = Client::new(Kind::Socks5, "h", 22, None).unwrap();
        let (_, step) = run(&mut c, b"HTTP/1.1 400 Bad");
        assert!(matches!(step, Step::Failed(_)), "{step:?}");

        let mut c = Client::new(Kind::Socks5, "h", 22, None).unwrap();
        let (_, step) = run(&mut c, &[5, 0, 5, 0, 0, 9]);
        assert!(
            matches!(step, Step::Failed(ref t) if t.contains("address type")),
            "{step:?}"
        );
    }

    #[test]
    fn http_connect_with_basic_login() {
        let mut c = Client::new(
            Kind::Http,
            "srv.example",
            22,
            Some(("Aladdin", "open sesame")),
        )
        .unwrap();
        let reply = b"HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\nSSH-2.0-x";
        let (sent, step) = run(&mut c, reply);
        assert_eq!(
            String::from_utf8(sent).unwrap(),
            "CONNECT srv.example:22 HTTP/1.1\r\nHost: srv.example:22\r\n\
             Proxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n"
        );
        assert_eq!(step, Step::Open { rest: Vec::new() });

        let mut c = Client::new(Kind::Http, "::1", 22, None).unwrap();
        assert!(
            String::from_utf8(c.start())
                .unwrap()
                .starts_with("CONNECT [::1]:22 HTTP/1.1\r\n")
        );
        // Bare line feeds, all at once, the banner after.
        assert_eq!(
            c.feed(b"HTTP/1.0 200 OK\n\nSSH-"),
            Step::Open {
                rest: b"SSH-".to_vec()
            }
        );
    }

    #[test]
    fn http_refusals_are_worded_and_bounded() {
        let mut c = Client::new(Kind::Http, "h", 22, None).unwrap();
        let (_, step) = run(
            &mut c,
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n",
        );
        assert!(
            matches!(step, Step::AuthFailed(ref t) if t.contains("wants")),
            "{step:?}"
        );

        let mut c = Client::new(Kind::Http, "h", 22, Some(("u", "p"))).unwrap();
        let (_, step) = run(&mut c, b"HTTP/1.1 407 No\r\n\r\n");
        assert!(
            matches!(step, Step::AuthFailed(ref t) if t.contains("refused")),
            "{step:?}"
        );

        let mut c = Client::new(Kind::Http, "h", 22, None).unwrap();
        let (_, step) = run(&mut c, b"HTTP/1.1 403 Forbidden \x1b[31m\r\n\r\n");
        assert_eq!(
            step,
            Step::Failed(
                "The HTTP proxy could not connect to h:22 (HTTP/1.1 403 Forbidden ?[31m).".into()
            )
        );

        let mut c = Client::new(Kind::Http, "h", 22, None).unwrap();
        let (_, step) = run(&mut c, b"SSH-2.0-OpenSSH\r\n\r\n");
        assert!(
            matches!(step, Step::Failed(ref t) if t.contains("not an HTTP")),
            "{step:?}"
        );

        let mut c = Client::new(Kind::Http, "h", 22, None).unwrap();
        let _ = c.start();
        let mut step = Step::Send(Vec::new());
        for _ in 0..=MAX_HTTP_REPLY {
            step = c.feed(b"a");
            if step != Step::Send(Vec::new()) {
                break;
            }
        }
        assert!(
            matches!(step, Step::Failed(ref t) if t.contains("too long")),
            "{step:?}"
        );
    }

    #[test]
    fn hosts_and_users_that_could_inject_are_refused() {
        assert!(Client::new(Kind::Http, "h\r\nX: y", 22, None).is_none());
        assert!(Client::new(Kind::Http, "h x", 22, None).is_none());
        assert!(Client::new(Kind::Http, "", 22, None).is_none());
        assert!(Client::new(Kind::Http, "h", 0, None).is_none());
        assert!(Client::new(Kind::Http, "h", 22, Some(("a:b", ""))).is_none());
        assert!(Client::new(Kind::Http, "h", 22, Some(("a\nb", ""))).is_none());
        assert!(Client::new(Kind::Socks5, "h", 22, Some((&"u".repeat(256), ""))).is_none());
        assert!(Client::new(Kind::Socks5, &"h".repeat(256), 22, None).is_none());
    }

    #[test]
    fn feeding_after_the_end_fails() {
        let mut c = Client::new(Kind::Socks5, "h", 22, None).unwrap();
        let _ = c.start();
        let _ = c.feed(&[5, 0xff]);
        assert_eq!(c.wants(), 0);
        assert!(matches!(c.feed(&[1]), Step::Failed(_)));
    }

    // ProxyServer (from FeroSSH's config crate).

    fn argv(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn urls_round_trip() {
        for (text, kind, host, port, user, back) in [
            (
                "socks5://proxy:1081",
                Kind::Socks5,
                "proxy",
                1081,
                None,
                "socks5://proxy:1081",
            ),
            (
                "SOCKS5H://me@proxy/",
                Kind::Socks5,
                "proxy",
                1080,
                Some("me"),
                "socks5://me@proxy:1080",
            ),
            (
                "http://[2001:db8::1]",
                Kind::Http,
                "2001:db8::1",
                8080,
                None,
                "http://[2001:db8::1]:8080",
            ),
            (
                "http://10.0.0.1:3128",
                Kind::Http,
                "10.0.0.1",
                3128,
                None,
                "http://10.0.0.1:3128",
            ),
        ] {
            let p = ProxyServer::parse(text).unwrap();
            assert_eq!(p.kind, kind, "{text}");
            assert_eq!(p.host, host, "{text}");
            assert_eq!(p.port, port, "{text}");
            assert_eq!(p.user.as_deref(), user, "{text}");
            assert_eq!(p.to_string(), back);
            assert_eq!(ProxyServer::parse(back), Some(p));
        }
    }

    #[test]
    fn bad_urls_and_passwords_are_refused() {
        for text in [
            "proxy:1080",
            "socks4://proxy",
            "https://proxy",
            "socks5://me:secret@proxy",
            "socks5://proxy:0",
            "socks5://proxy/path",
            "socks5://",
            "http://a b",
            "http://-oProxyCommand=calc",
            "socks5://@proxy",
        ] {
            assert_eq!(ProxyServer::parse(text), None, "{text}");
        }
    }

    #[test]
    fn proxy_tool_commands_are_read() {
        let p = ProxyServer::from_command(&argv("nc -X 5 -x proxy:1081 %h %p")).unwrap();
        assert_eq!(p.to_string(), "socks5://proxy:1081");
        let p = ProxyServer::from_command(&argv("/usr/bin/nc -x proxy %h %p")).unwrap();
        assert_eq!(p.to_string(), "socks5://proxy:1080");
        let p =
            ProxyServer::from_command(&argv("nc -X connect -x proxy:3128 -P me %h %p")).unwrap();
        assert_eq!(p.to_string(), "http://me@proxy:3128");
        let p = ProxyServer::from_command(&argv(
            r"C:\Tools\ncat.exe --proxy proxy:1080 --proxy-type socks5 %h %p",
        ))
        .unwrap();
        assert_eq!(p.to_string(), "socks5://proxy:1080");
        let p = ProxyServer::from_command(&argv("ncat --proxy proxy %h %p")).unwrap();
        assert_eq!(p.to_string(), "http://proxy:3128");
        let p = ProxyServer::from_command(&argv("nc -X connect -x proxy %h %p")).unwrap();
        assert_eq!(p.to_string(), "http://proxy:3128");
        let p = ProxyServer::from_command(&argv("connect -S me@proxy:1080 %h %p")).unwrap();
        assert_eq!(p.to_string(), "socks5://me@proxy:1080");
        let p = ProxyServer::from_command(&argv("connect -H proxy:3128 %h %p")).unwrap();
        assert_eq!(p.to_string(), "http://proxy:3128");
    }

    #[test]
    fn other_commands_stay_commands() {
        for line in [
            "nc %h %p",
            "nc -X 4 -x proxy %h %p",
            "nc -X 5 -x proxy -w 5 %h %p",
            "nc -x proxy %h:%p",
            "nc -x proxy %h %p extra",
            "ncat --proxy proxy --proxy-auth me:pw %h %p",
            "ncat --proxy proxy --proxy-type socks4 %h %p",
            "connect %h %p",
            "ssh -W %h:%p bastion",
            "nc -x %h %h %p",
            "corkscrew proxy 3128 %h %p",
            "connect -S %r@proxy:1080 %h %p",
            "nc -X connect -x proxy:3128 -P %r %h %p",
            "connect -H proxy %h %p",
        ] {
            assert_eq!(ProxyServer::from_command(&argv(line)), None, "{line}");
        }
    }

    #[test]
    fn valid_and_client() {
        let p = ProxyServer::parse("socks5://me@proxy:1080").unwrap();
        assert_eq!(p.to_string(), "socks5://me@proxy:1080");
        assert!(p.is_valid());
        assert!(p.client("server", 22, Some("pw")).is_some());
        assert!(p.client("a\r\nb", 22, Some("pw")).is_none());
    }

    #[test]
    fn handshake_over_a_stream() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let (mut a, mut b) = tokio::io::duplex(1024);
            let proxy = tokio::spawn(async move {
                let mut hello = [0u8; 3];
                b.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello, [5, 1, 0]);
                b.write_all(&[5, 0]).await.unwrap();
                let mut req = [0u8; 4 + 1 + 6 + 2];
                b.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[..5], &[5, 1, 0, 3, 6]);
                assert_eq!(&req[5..11], b"server");
                b.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 22])
                    .await
                    .unwrap();
                b.write_all(b"SSH-2.0-x\r\n").await.unwrap();
                b
            });
            let c = Client::new(Kind::Socks5, "server", 22, None).unwrap();
            let rest = handshake(&mut a, c).await.unwrap();
            assert!(rest.is_empty(), "the server's bytes stay in the stream");
            let mut banner = [0u8; 11];
            a.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"SSH-2.0-x\r\n");
            drop(proxy.await.unwrap());

            let (mut a, mut b) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut hello = [0u8; 3];
                b.read_exact(&mut hello).await.unwrap();
                b.write_all(&[5, 0xff]).await.unwrap();
            });
            let c = Client::new(Kind::Socks5, "server", 22, None).unwrap();
            assert!(matches!(
                handshake(&mut a, c).await,
                Err(ProxyError::Auth(_))
            ));
        });
    }
}
