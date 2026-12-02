// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! SSH connections: connect, verify the host key, authenticate, open channels.
//!
//! Built on russh with the ring backend. The transport comes from a
//! [`Connector`], host keys are checked against [`KnownHostsStore`], and
//! every prompt goes back to the application through a trait.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, MethodKind, Preferred, SshId, cipher, compression, kex, mac};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::hostkeys::{
    HostKeyPolicy, HostKeyStatus, KnownHostsStore, UnknownHostKey, fingerprint, host_name,
};
use crate::sanitize;
use crate::traits::{AgentConnector, BoxFuture, BoxedStream, Connector};

pub use russh::keys::ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};

/// Version string sent to the server.
const CLIENT_ID: &str = concat!("SSH-2.0-FeroCore_", env!("CARGO_PKG_VERSION"));

/// Which algorithms a connection may use.
///
/// The defaults are modern-only: `mlkem768x25519-sha256` and
/// `curve25519-sha256` key exchange; ed25519 and ECDSA host keys;
/// chacha20-poly1305 and AES-GCM. `ssh-rsa` (SHA-1), CBC ciphers and
/// Diffie-Hellman groups are never offered. RSA with SHA-2
/// (`rsa-sha2-512`, `rsa-sha2-256`) can be enabled per profile for older
/// servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AlgorithmPolicy {
    /// Allow RSA host keys and user keys with SHA-2 signatures.
    pub allow_rsa_sha2: bool,
    /// Also offer the older algorithms of [`LEGACY_ALGORITHMS`], after the
    /// modern ones: for switches and appliances that have nothing newer.
    /// Still no SHA-1, CBC, DSA or `ssh-rsa`.
    pub legacy: bool,
}

/// What [`AlgorithmPolicy::legacy`] adds: ECDH over the NIST curves,
/// Diffie-Hellman groups 14 (SHA-256), 16 and 18, AES-CTR, and plain
/// (encrypt-and-MAC) HMAC-SHA2.
pub const LEGACY_ALGORITHMS: &[&str] = &[
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
    "aes256-ctr",
    "aes128-ctr",
    "hmac-sha2-512",
    "hmac-sha2-256",
];

/// Whether `name` (a key exchange, cipher or MAC) is one only the legacy
/// switch offers.
#[must_use]
pub fn is_legacy(name: &str) -> bool {
    LEGACY_ALGORITHMS.contains(&name)
}

const LEGACY_KEX: &[kex::Name] = &[
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_G16_SHA512,
    kex::DH_G18_SHA512,
    kex::DH_G14_SHA256,
];

impl AlgorithmPolicy {
    /// Enable or disable RSA with SHA-2 signatures.
    #[must_use]
    pub fn with_rsa_sha2(mut self, allow: bool) -> Self {
        self.allow_rsa_sha2 = allow;
        self
    }

    /// Offer the older algorithms too (see [`AlgorithmPolicy::legacy`]).
    #[must_use]
    pub fn with_legacy(mut self, legacy: bool) -> Self {
        self.legacy = legacy;
        self
    }

    fn allows_key(&self, alg: &Algorithm) -> bool {
        match alg {
            Algorithm::Ed25519 | Algorithm::Ecdsa { .. } => true,
            Algorithm::Rsa { hash } => self.allow_rsa_sha2 && hash.is_some(),
            _ => false,
        }
    }

    /// Keys the user may log in with: the host key algorithms, and FIDO
    /// security keys (`sk-ssh-ed25519@openssh.com`,
    /// `sk-ecdsa-sha2-nistp256@openssh.com`), which only an agent can sign
    /// with (the authenticator holds the private key).
    fn allows_user_key(&self, alg: &Algorithm) -> bool {
        matches!(alg, Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256) || self.allows_key(alg)
    }

    /// Host key algorithms in preference order. Algorithms already recorded
    /// for the host come first, so the server presents a key we know.
    fn host_key_algorithms(&self, known: &[Algorithm]) -> Vec<Algorithm> {
        let mut all = vec![
            Algorithm::Ed25519,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
        ];
        if self.allow_rsa_sha2 {
            all.push(Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            });
            all.push(Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            });
        }
        let is_known = |a: &Algorithm| {
            known.iter().any(|k| match (k, a) {
                // known_hosts records "ssh-rsa" for every RSA key.
                (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
                _ => k == a,
            })
        };
        let (mut first, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(is_known);
        first.extend(rest);
        first
    }

    pub(crate) fn preferred(&self, known: &[Algorithm]) -> Preferred {
        let mut kex = vec![
            kex::MLKEM768X25519_SHA256,
            kex::CURVE25519,
            kex::CURVE25519_PRE_RFC_8731,
        ];
        let mut cipher = vec![
            cipher::CHACHA20_POLY1305,
            cipher::AES_256_GCM,
            cipher::AES_128_GCM,
        ];
        // Only used with non-AEAD ciphers: encrypt-then-MAC SHA-2 first.
        let mut mac = vec![mac::HMAC_SHA512_ETM, mac::HMAC_SHA256_ETM];
        if self.legacy {
            kex.extend_from_slice(LEGACY_KEX);
            cipher.extend([cipher::AES_256_CTR, cipher::AES_128_CTR]);
            mac.extend([mac::HMAC_SHA512, mac::HMAC_SHA256]);
        }
        // Not algorithms, and last: signal RFC 8308 extensions and strict
        // KEX (the Terrapin countermeasure).
        kex.extend([
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]);
        Preferred {
            kex: Cow::Owned(kex),
            host_key_certificates: Cow::Owned(Vec::new()),
            key: Cow::Owned(self.host_key_algorithms(known)),
            cipher: Cow::Owned(cipher),
            mac: Cow::Owned(mac),
            compression: Cow::Owned(vec![compression::NONE]),
        }
    }
}

/// Where and as whom to connect.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConnectOptions {
    /// Host name or address, passed to the [`Connector`] and used for
    /// `known_hosts`.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Remote user name.
    pub user: String,
    /// Allowed algorithms.
    pub algorithms: AlgorithmPolicy,
    /// Send a keepalive after this much silence from the server.
    pub keepalive_interval: Option<Duration>,
    /// Unanswered keepalives before the connection counts as lost
    /// (OpenSSH's `ServerAliveCountMax`, default 3).
    pub keepalive_max: usize,
    /// Give up if the TCP connection, the server's banner and the key
    /// exchange take longer than this (`ConnectTimeout`); `None` waits as
    /// long as the network does. Authentication is not included: it may
    /// wait for the user.
    pub connect_timeout: Option<Duration>,
}

impl ConnectOptions {
    /// Options for `user@host:port` with the default algorithm policy.
    pub fn new(host: impl Into<String>, port: u16, user: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port,
            user: user.into(),
            algorithms: AlgorithmPolicy::default(),
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            connect_timeout: Some(Duration::from_secs(30)),
        }
    }

    /// Set the algorithm policy.
    #[must_use]
    pub fn with_algorithms(mut self, algorithms: AlgorithmPolicy) -> Self {
        self.algorithms = algorithms;
        self
    }
}

/// An authentication method, as reported by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthMethod {
    /// `none`
    None,
    /// `password`
    Password,
    /// `publickey`
    PublicKey,
    /// `hostbased`
    HostBased,
    /// `keyboard-interactive`
    KeyboardInteractive,
    /// `gssapi-with-mic`
    GssapiWithMic,
}

impl From<&MethodKind> for AuthMethod {
    fn from(m: &MethodKind) -> Self {
        match m {
            MethodKind::None => AuthMethod::None,
            MethodKind::Password => AuthMethod::Password,
            MethodKind::PublicKey => AuthMethod::PublicKey,
            MethodKind::HostBased => AuthMethod::HostBased,
            MethodKind::KeyboardInteractive => AuthMethod::KeyboardInteractive,
            MethodKind::GssapiWithMic => AuthMethod::GssapiWithMic,
        }
    }
}

/// Result of an authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    /// Authenticated.
    Success,
    /// Not (yet) authenticated.
    Failure {
        /// Methods the server is willing to continue with.
        remaining_methods: Vec<AuthMethod>,
        /// The method succeeded but the server requires another one too.
        partial_success: bool,
    },
}

impl AuthResult {
    /// `true` if authenticated.
    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, AuthResult::Success)
    }

    fn from_russh(r: russh::client::AuthResult) -> Self {
        match r {
            russh::client::AuthResult::Success => AuthResult::Success,
            russh::client::AuthResult::Failure {
                remaining_methods,
                partial_success,
            } => AuthResult::Failure {
                remaining_methods: remaining_methods.iter().map(AuthMethod::from).collect(),
                partial_success,
            },
        }
    }
}

/// One keyboard-interactive prompt. Text is already sanitised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbdPrompt {
    /// Prompt text.
    pub prompt: String,
    /// Whether the answer may be shown while typing.
    pub echo: bool,
}

/// A keyboard-interactive request from the server. Text is already sanitised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KbdRequest {
    /// Name of the challenge (may be empty).
    pub name: String,
    /// Instructions (may be empty, may contain newlines).
    pub instructions: String,
    /// The prompts; there may be none.
    pub prompts: Vec<KbdPrompt>,
}

/// Answers keyboard-interactive prompts, normally by asking the user.
pub trait KbdInteractivePrompter: Send + Sync {
    /// Return one answer per prompt, or `None` to cancel.
    fn respond<'a>(
        &'a self,
        request: &'a KbdRequest,
    ) -> BoxFuture<'a, Option<Vec<Zeroizing<String>>>>;
}

/// What can be learned about a private key file without its passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyInfo {
    /// The key needs a passphrase.
    pub encrypted: bool,
    /// SHA-256 fingerprint of the public key, if the format stores it
    /// unencrypted (OpenSSH keys do; encrypted PKCS#8 and PEM keys don't).
    pub fingerprint: Option<String>,
    /// Key algorithm, if known (for example `ssh-ed25519`).
    pub algorithm: Option<String>,
}

/// Inspect a private key without decrypting it.
///
/// # Errors
/// If the data is not a private key in a supported format.
pub fn inspect_private_key(data: &str) -> Result<KeyInfo> {
    if let Ok(key) = PrivateKey::from_openssh(data) {
        return Ok(KeyInfo {
            encrypted: key.is_encrypted(),
            fingerprint: Some(key.public_key().fingerprint(HashAlg::Sha256).to_string()),
            algorithm: Some(key.algorithm().to_string()),
        });
    }
    match russh::keys::decode_secret_key(data, None) {
        Ok(key) => Ok(KeyInfo {
            encrypted: false,
            fingerprint: Some(key.public_key().fingerprint(HashAlg::Sha256).to_string()),
            algorithm: Some(key.algorithm().to_string()),
        }),
        Err(russh::keys::Error::KeyIsEncrypted) => Ok(KeyInfo {
            encrypted: true,
            fingerprint: None,
            algorithm: None,
        }),
        Err(e) => Err(e.into()),
    }
}

/// Decode a private key (OpenSSH, PKCS#8 or PuTTY format).
pub fn decode_private_key(
    data: &str,
    passphrase: Option<&Zeroizing<String>>,
) -> Result<PrivateKey> {
    Ok(russh::keys::decode_secret_key(
        data,
        passphrase.map(|p| p.as_str()),
    )?)
}

/// Algorithms negotiated for a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Negotiated {
    /// Key exchange, for example `mlkem768x25519-sha256`.
    pub kex: String,
    /// Host key algorithm, for example `ssh-ed25519`.
    pub host_key: String,
    /// Cipher, for example `chacha20-poly1305@openssh.com`.
    pub cipher: String,
    /// MAC from client to server; `none` for AEAD ciphers, whose own tag
    /// authenticates (russh reports their MAC so).
    pub mac: String,
}

impl Negotiated {
    /// The older algorithms in use, those only the legacy switch offers.
    #[must_use]
    pub fn legacy(&self) -> Vec<&str> {
        [&self.kex, &self.cipher, &self.mac]
            .into_iter()
            .map(String::as_str)
            .filter(|n| is_legacy(n))
            .collect()
    }
}

/// Shared between the russh handler and the [`Session`].
#[derive(Default)]
struct Shared {
    banner: Option<String>,
    negotiated: Option<Negotiated>,
    /// Remote forwards this side asked for, so connections the server
    /// opens for them can be told from ones nobody asked for.
    remote_forwards: Vec<RemoteEntry>,
    /// How the connection ended, once it has.
    end: Option<SessionEnd>,
    /// Where the server's agent channels go; `None`: they are refused.
    agent_forward: Option<tokio::sync::mpsc::Sender<BoxedAgentStream>>,
    /// Where the server's X11 channels go; `None`: they are refused.
    x11_forward: Option<tokio::sync::mpsc::Sender<X11Connection>>,
    /// The host proved itself with a certificate.
    host_certificate: Option<HostCertificateInfo>,
    /// The plain host key the server proved itself with.
    used_key: Option<PublicKey>,
    /// The host keys the server listed after the login
    /// (`hostkeys-00@openssh.com`), not yet proven.
    announced: Option<Vec<PublicKey>>,
}

/// What the server's list of host keys would change in `known_hosts`
/// (OpenSSH's `UpdateHostKeys`), from [`Session::host_key_update`]. The
/// added keys are proven: the server signed with each.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostKeyUpdate {
    /// Host as connected to.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Keys the server has that `known_hosts` does not record.
    pub added: Vec<PublicKey>,
    /// Keys `known_hosts` records that the server no longer has.
    pub removed: Vec<PublicKey>,
}

impl HostKeyUpdate {
    /// An update for `host` on `port` (an application that checked one
    /// passed on by another process, say).
    #[must_use]
    pub fn new(host: &str, port: u16, added: Vec<PublicKey>, removed: Vec<PublicKey>) -> Self {
        Self {
            host: host.to_owned(),
            port,
            added,
            removed,
        }
    }
}

/// Most host keys of a server considered at once.
const MAX_ANNOUNCED: usize = 16;

/// The host certificate a connection was accepted with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostCertificateInfo {
    /// SHA-256 fingerprint of the CA key.
    pub ca_fingerprint: String,
    /// The certificate's key ID (sanitised).
    pub key_id: String,
    /// Valid until (seconds since 1970; `u64::MAX`: forever).
    pub valid_before: u64,
}

/// What to ask for on a new session channel, before its shell or command
/// starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChannelOptions {
    /// Ask the server to forward the agent (`auth-agent-req@openssh.com`).
    pub forward_agent: bool,
    /// Ask the server to forward X11 (`x11-req`).
    pub x11: Option<X11Request>,
}

impl ChannelOptions {
    /// Ask for agent forwarding.
    #[must_use]
    pub fn with_agent(mut self, forward_agent: bool) -> Self {
        self.forward_agent = forward_agent;
        self
    }

    /// Ask for X11 forwarding.
    #[must_use]
    pub fn with_x11(mut self, x11: Option<X11Request>) -> Self {
        self.x11 = x11;
        self
    }
}

/// An `x11-req`: the authorisation the server hands X programs. Give the
/// server a made-up cookie, not the real one, and check and swap it on each
/// connection (OpenSSH does the same).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct X11Request {
    /// The authorisation protocol, normally `MIT-MAGIC-COOKIE-1`.
    pub protocol: String,
    /// The cookie, in hex.
    pub cookie_hex: String,
    /// The screen number.
    pub screen: u32,
}

impl X11Request {
    /// An `MIT-MAGIC-COOKIE-1` request with `cookie`.
    #[must_use]
    pub fn mit_cookie(cookie: &[u8], screen: u32) -> Self {
        use std::fmt::Write as _;
        let mut cookie_hex = String::with_capacity(cookie.len() * 2);
        for b in cookie {
            let _ = write!(cookie_hex, "{b:02x}");
        }
        Self {
            protocol: "MIT-MAGIC-COOKIE-1".to_owned(),
            cookie_hex,
            screen,
        }
    }
}

impl std::fmt::Debug for X11Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X11Request")
            .field("protocol", &self.protocol)
            .field("screen", &self.screen)
            .finish_non_exhaustive()
    }
}

/// A connection an X program on the server made to the forwarded display.
/// It starts with the program's connection setup, which carries the cookie
/// of the [`X11Request`]: check it before passing anything on.
#[non_exhaustive]
pub struct X11Connection {
    /// Where the server says it came from (sanitised server text).
    pub originator_address: String,
    /// Its port.
    pub originator_port: u32,
    /// The connection.
    pub stream: BoxedStream,
}

impl std::fmt::Debug for X11Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X11Connection")
            .field("originator_address", &self.originator_address)
            .field("originator_port", &self.originator_port)
            .finish_non_exhaustive()
    }
}

/// How many of the server's X11 channels may wait for the application;
/// more are refused.
const X11_QUEUE: usize = 16;

/// A channel the server opened to the forwarded agent
/// (`auth-agent@openssh.com`): the agent protocol, as from a client.
pub type BoxedAgentStream = Box<dyn crate::traits::AsyncStream>;

/// How many of the server's agent channels may wait for the application;
/// more are refused.
const AGENT_QUEUE: usize = 8;

/// How a connection ended, from [`Session::end_reason`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionEnd {
    /// The server said goodbye (`SSH_MSG_DISCONNECT`): it, or someone on
    /// it, ended the session.
    ServerDisconnected {
        /// The reason code, for example `ByApplication`.
        reason: String,
        /// The server's message, sanitised.
        message: String,
    },
    /// The transport broke or keepalives went unanswered: the network
    /// went away, the laptop slept, the server rebooted without a word.
    Lost(String),
}

impl SessionEnd {
    /// Whether this looks like a dropped connection worth reconnecting:
    /// a lost transport, or a server that reported a lost connection
    /// itself. A server that ended the session on purpose is not.
    #[must_use]
    pub fn is_drop(&self) -> bool {
        match self {
            SessionEnd::Lost(_) => true,
            SessionEnd::ServerDisconnected { reason, .. } => reason == "ConnectionLost",
        }
    }
}

struct RemoteEntry {
    id: u64,
    address: String,
    port: u32,
    sender: tokio::sync::mpsc::Sender<ForwardedConnection>,
}

impl Shared {
    /// The forward a `forwarded-tcpip` channel belongs to: same address
    /// and port, or the only forward on that port (servers may report the
    /// address differently, e.g. `127.0.0.1` for `localhost`).
    fn remote_for(
        &self,
        address: &str,
        port: u32,
    ) -> Option<tokio::sync::mpsc::Sender<ForwardedConnection>> {
        let on_port: Vec<_> = self
            .remote_forwards
            .iter()
            .filter(|e| e.port == port)
            .collect();
        on_port
            .iter()
            .find(|e| e.address.eq_ignore_ascii_case(address))
            .or(if on_port.len() == 1 {
                on_port.first()
            } else {
                None
            })
            .map(|e| e.sender.clone())
    }
}

/// How many accepted connections may wait for the application per remote
/// forward; more are refused.
const REMOTE_QUEUE: usize = 32;

struct Handler {
    host: String,
    port: u16,
    known_hosts: KnownHostsStore,
    policy: Arc<dyn HostKeyPolicy>,
    algorithms: AlgorithmPolicy,
    shared: Arc<Mutex<Shared>>,
    /// Woken when the server lists its host keys.
    announced: Arc<tokio::sync::Notify>,
}

impl client::Handler for Handler {
    type Error = Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool> {
        let key = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(cert) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                return match self.known_hosts.load()?.check_certificate(
                    &self.host,
                    self.port,
                    cert,
                    now,
                    self.algorithms.allow_rsa_sha2,
                ) {
                    Ok(()) => {
                        if let Ok(mut s) = self.shared.lock() {
                            s.host_certificate = Some(HostCertificateInfo {
                                ca_fingerprint: cert
                                    .signature_key()
                                    .fingerprint(HashAlg::Sha256)
                                    .to_string(),
                                key_id: crate::sanitize::single_line(cert.key_id()),
                                valid_before: cert.valid_before(),
                            });
                        }
                        Ok(true)
                    }
                    Err(reason) => Err(Error::HostCertificateRejected {
                        host: host_name(&self.host, self.port),
                        reason,
                    }),
                };
            }
        };
        let name = host_name(&self.host, self.port);
        let fp = fingerprint(key);
        let alg = key.algorithm();
        // Negotiation only offers allowed algorithms; check again anyway.
        let allowed = match alg {
            Algorithm::Rsa { .. } => self.algorithms.allow_rsa_sha2,
            ref a => self.algorithms.allows_key(a),
        };
        if !allowed {
            return Err(Error::AlgorithmNotAllowed(alg.to_string()));
        }
        if let Ok(mut s) = self.shared.lock() {
            s.used_key = Some(key.clone());
        }
        match self.known_hosts.load()?.check(&self.host, self.port, key) {
            HostKeyStatus::Known => Ok(true),
            HostKeyStatus::Revoked => Err(Error::HostKeyRevoked {
                host: name,
                fingerprint: fp,
            }),
            HostKeyStatus::Changed { recorded } => Err(Error::HostKeyChanged {
                host: name,
                presented: fp,
                expected: recorded.iter().map(fingerprint).collect(),
            }),
            HostKeyStatus::Unknown => {
                let info = UnknownHostKey::new(&self.host, self.port, key);
                if self.policy.confirm_unknown(&info).await {
                    self.known_hosts.add(&self.host, self.port, key)?;
                    Ok(true)
                } else {
                    Err(Error::HostKeyNotAccepted {
                        host: name,
                        fingerprint: fp,
                    })
                }
            }
        }
    }

    async fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        _session: &mut client::Session,
    ) -> Result<()> {
        if let Ok(mut s) = self.shared.lock() {
            // Once per connection, a bounded number.
            if s.announced.is_none() {
                s.announced = Some(keys.into_iter().take(MAX_ANNOUNCED).collect());
            }
        }
        self.announced.notify_waiters();
        Ok(())
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<()> {
        if let Ok(mut s) = self.shared.lock() {
            s.negotiated = Some(Negotiated {
                kex: names.kex.as_ref().to_owned(),
                host_key: names.key.to_string(),
                cipher: names.cipher.as_ref().to_owned(),
                mac: names.client_mac.as_ref().to_owned(),
            });
        }
        Ok(())
    }

    async fn disconnected(&mut self, reason: client::DisconnectReason<Self::Error>) -> Result<()> {
        let (end, result) = match reason {
            client::DisconnectReason::ReceivedDisconnect(info) => (
                SessionEnd::ServerDisconnected {
                    reason: format!("{:?}", info.reason_code),
                    message: sanitize::single_line(&info.message),
                },
                Ok(()),
            ),
            client::DisconnectReason::Error(e) => {
                let why = match &e {
                    Error::Ssh(russh::Error::KeepaliveTimeout) => {
                        "the server stopped answering keepalives".to_owned()
                    }
                    Error::Ssh(russh::Error::InactivityTimeout) => "inactivity timeout".to_owned(),
                    Error::Ssh(russh::Error::IO(io)) | Error::Io(io) => io.to_string(),
                    other => other.to_string(),
                };
                (SessionEnd::Lost(why), Err(e))
            }
        };
        if let Ok(mut s) = self.shared.lock() {
            s.end.get_or_insert(end);
        }
        result
    }

    async fn auth_banner(&mut self, banner: &str, _session: &mut client::Session) -> Result<()> {
        if let Ok(mut s) = self.shared.lock() {
            s.banner = Some(sanitize::multi_line(banner));
        }
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<()> {
        let sender = self
            .shared
            .lock()
            .ok()
            .and_then(|s| s.remote_for(connected_address, connected_port));
        // Refuse connections for forwards nobody asked for (a server must
        // not be able to make this side connect anywhere on its own), and
        // ones the application is too slow to take.
        let permit = sender.as_ref().and_then(|s| s.try_reserve().ok());
        let Some(permit) = permit else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        permit.send(ForwardedConnection {
            originator_address: sanitize::single_line(originator_address),
            originator_port: u16::try_from(originator_port).unwrap_or(0),
            stream: Box::new(channel.into_stream()),
        });
        Ok(())
    }

    /// Refused unless the application accepts agent channels (russh would
    /// accept them by default).
    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<()> {
        let sender = self
            .shared
            .lock()
            .ok()
            .and_then(|s| s.agent_forward.clone());
        let permit = sender.as_ref().and_then(|s| s.try_reserve().ok());
        let Some(permit) = permit else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        permit.send(Box::new(channel.into_stream()));
        Ok(())
    }

    /// Refused unless the application accepts X11 channels (russh would
    /// accept them by default).
    async fn server_channel_open_x11(
        &mut self,
        channel: russh::Channel<client::Msg>,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<()> {
        let sender = self.shared.lock().ok().and_then(|s| s.x11_forward.clone());
        let permit = sender.as_ref().and_then(|s| s.try_reserve().ok());
        let Some(permit) = permit else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        permit.send(X11Connection {
            originator_address: crate::sanitize::single_line(originator_address),
            originator_port,
            stream: Box::new(channel.into_stream()),
        });
        Ok(())
    }
}

/// A connection the server accepted for a [`RemoteForward`]. Connect it to
/// the forward's target and [`pump`](crate::forward::pump) the two.
#[non_exhaustive]
pub struct ForwardedConnection {
    /// Who connected to the server (sanitised server text).
    pub originator_address: String,
    /// Their port.
    pub originator_port: u16,
    /// The connection.
    pub stream: BoxedStream,
}

impl std::fmt::Debug for ForwardedConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardedConnection")
            .field("originator_address", &self.originator_address)
            .field("originator_port", &self.originator_port)
            .finish_non_exhaustive()
    }
}

/// A port the server listens on for this side (`ssh -R`), from
/// [`Session::request_remote_forward`]. Dropping it stops accepting its
/// connections; [`Session::cancel_remote_forward`] also tells the server
/// to stop listening.
pub struct RemoteForward {
    id: u64,
    address: String,
    port: u16,
    receiver: tokio::sync::mpsc::Receiver<ForwardedConnection>,
    shared: Arc<Mutex<Shared>>,
}

impl std::fmt::Debug for RemoteForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteForward")
            .field("address", &self.address)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl RemoteForward {
    /// The address the server listens on, as requested.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The port the server listens on (the one it chose, if 0 was asked).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The next connection; `None` once the session has closed.
    pub async fn accept(&mut self) -> Option<ForwardedConnection> {
        self.receiver.recv().await
    }
}

impl Drop for RemoteForward {
    fn drop(&mut self) {
        if let Ok(mut s) = self.shared.lock() {
            s.remote_forwards.retain(|e| e.id != self.id);
        }
    }
}

/// An SSH connection.
pub struct Session {
    handle: client::Handle<Handler>,
    user: String,
    algorithms: AlgorithmPolicy,
    shared: Arc<Mutex<Shared>>,
    /// `host` or `[host]:port`, for messages.
    name: String,
    /// The jump host this connection runs through; kept open as long as
    /// this session exists.
    via: Option<Arc<Session>>,
    host: String,
    port: u16,
    known_hosts: KnownHostsStore,
    /// Woken when the server lists its host keys.
    announced: Arc<tokio::sync::Notify>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Connect, run the key exchange and verify the host key.
    ///
    /// Unknown host keys are passed to `policy`; changed or revoked keys fail
    /// with [`Error::HostKeyChanged`] / [`Error::HostKeyRevoked`].
    pub async fn connect(
        options: &ConnectOptions,
        connector: &dyn Connector,
        known_hosts: KnownHostsStore,
        policy: Arc<dyn HostKeyPolicy>,
    ) -> Result<Self> {
        with_timeout(options.connect_timeout, &options.host, async {
            let stream = connector.connect(&options.host, options.port).await?;
            Self::handshake(options, stream, known_hosts, policy, None).await
        })
        .await
    }

    /// Connect to `options.host` through the jump host `via` (SSH
    /// ProxyJump): `via` opens a tunnel to the host and port, and this
    /// connection runs inside it, end-to-end encrypted, so the jump host
    /// cannot read or change it.
    ///
    /// The host key is checked exactly as in [`Session::connect`], under
    /// the name and port in `options` (as OpenSSH does). `via` stays open
    /// while this session exists; chain more hops by passing this session
    /// as the next `via`.
    ///
    /// # Errors
    /// [`Error::TunnelRefused`] if the jump host cannot reach the target,
    /// or any error of [`Session::connect`].
    pub async fn connect_via(
        options: &ConnectOptions,
        via: Arc<Session>,
        known_hosts: KnownHostsStore,
        policy: Arc<dyn HostKeyPolicy>,
    ) -> Result<Self> {
        with_timeout(options.connect_timeout, &options.host, async {
            let stream = via.open_tunnel(&options.host, options.port).await?;
            Self::handshake(options, stream, known_hosts, policy, Some(via)).await
        })
        .await
    }

    async fn handshake(
        options: &ConnectOptions,
        stream: BoxedStream,
        known_hosts: KnownHostsStore,
        policy: Arc<dyn HostKeyPolicy>,
        via: Option<Arc<Session>>,
    ) -> Result<Self> {
        let db = known_hosts.load()?;
        let known = db.known_algorithms(&options.host, options.port);
        let mut preferred = options.algorithms.preferred(&known);
        if db.has_authority(&options.host, options.port) {
            // Host certificates of the allowed key types, before plain keys.
            preferred.host_key_certificates = preferred.key.clone();
        }
        let config = client::Config {
            client_id: SshId::Standard(Cow::Borrowed(CLIENT_ID)),
            preferred,
            keepalive_interval: options.keepalive_interval,
            keepalive_max: options.keepalive_max.max(1),
            nodelay: true,
            ..Default::default()
        };
        let shared = Arc::new(Mutex::new(Shared::default()));
        let announced = Arc::new(tokio::sync::Notify::new());
        let handler = Handler {
            host: options.host.clone(),
            port: options.port,
            known_hosts: known_hosts.clone(),
            policy,
            algorithms: options.algorithms.clone(),
            shared: shared.clone(),
            announced: announced.clone(),
        };
        let handle = client::connect_stream(Arc::new(config), stream, handler).await?;
        Ok(Self {
            handle,
            user: options.user.clone(),
            algorithms: options.algorithms.clone(),
            shared,
            name: host_name(&options.host, options.port),
            via,
            host: options.host.clone(),
            port: options.port,
            known_hosts,
            announced,
        })
    }

    /// Open a TCP connection from this server to `host:port` (an SSH
    /// `direct-tcpip` channel) and return it as a stream. The server
    /// resolves the name and makes the connection; used for jump hosts and
    /// local port forwarding.
    ///
    /// Some servers (Win32-OpenSSH) confirm the tunnel before their own
    /// connection is made; if that then fails, the stream ends at once
    /// (reads return end of file) instead of this returning an error.
    ///
    /// # Errors
    /// [`Error::TunnelRefused`] if the server cannot or will not connect
    /// (for example `AllowTcpForwarding no`, or nothing listens there).
    pub async fn open_tunnel(&self, host: &str, port: u16) -> Result<BoxedStream> {
        self.open_tunnel_from(host, port, "127.0.0.1", 0).await
    }

    /// [`Session::open_tunnel`] for a forwarded connection: `originator`
    /// and `originator_port` say who connected locally (the server may log
    /// them).
    ///
    /// # Errors
    /// As [`Session::open_tunnel`].
    pub async fn open_tunnel_from(
        &self,
        host: &str,
        port: u16,
        originator: &str,
        originator_port: u16,
    ) -> Result<BoxedStream> {
        match self
            .handle
            .channel_open_direct_tcpip(
                host,
                u32::from(port),
                originator,
                u32::from(originator_port),
            )
            .await
        {
            Ok(channel) => Ok(Box::new(channel.into_stream())),
            Err(russh::Error::ChannelOpenFailure(reason)) => Err(Error::TunnelRefused {
                server: self.name.clone(),
                destination: host_name(&sanitize::single_line(host), port),
                reason: tunnel_failure(&reason).to_owned(),
            }),
            Err(e) => Err(e.into()),
        }
    }

    /// Ask the server to listen on `address:port` and pass each connection
    /// to this side (`ssh -R`; a `tcpip-forward` request). Port 0 lets the
    /// server choose; [`RemoteForward::port`] says which. Whether the
    /// server listens beyond its loopback interface is up to its
    /// `GatewayPorts` setting.
    ///
    /// Connections the server opens for ports nobody asked for are always
    /// refused.
    ///
    /// # Errors
    /// [`Error::ForwardRefused`] if the server declines (for example
    /// `AllowTcpForwarding local`, or the port is in use there).
    pub async fn request_remote_forward(&self, address: &str, port: u16) -> Result<RemoteForward> {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (sender, receiver) = tokio::sync::mpsc::channel(REMOTE_QUEUE);
        let register = |port: u32| {
            if let Ok(mut s) = self.shared.lock() {
                s.remote_forwards.push(RemoteEntry {
                    id,
                    address: address.to_owned(),
                    port,
                    sender: sender.clone(),
                });
            }
        };
        let unregister = || {
            if let Ok(mut s) = self.shared.lock() {
                s.remote_forwards.retain(|e| e.id != id);
            }
        };
        // Register a fixed port first, so a connection arriving right after
        // the server's reply is not refused.
        if port != 0 {
            register(u32::from(port));
        }
        let bound = match self.handle.tcpip_forward(address, u32::from(port)).await {
            Ok(bound) => bound,
            Err(russh::Error::RequestDenied) => {
                unregister();
                return Err(Error::ForwardRefused {
                    server: self.name.clone(),
                    listen: listen_name(&sanitize::single_line(address), port),
                });
            }
            Err(e) => {
                unregister();
                return Err(e.into());
            }
        };
        let port = if port == 0 {
            let chosen = u16::try_from(bound).map_err(|_| Error::ForwardRefused {
                server: self.name.clone(),
                listen: format!("{address}: invalid port {bound}"),
            })?;
            register(bound);
            chosen
        } else {
            port
        };
        Ok(RemoteForward {
            id,
            address: address.to_owned(),
            port,
            receiver,
            shared: self.shared.clone(),
        })
    }

    /// Tell the server to stop listening for `forward`, and stop accepting
    /// its connections. Connections already open stay open.
    ///
    /// # Errors
    /// If the server refuses or the connection is gone.
    pub async fn cancel_remote_forward(&self, forward: RemoteForward) -> Result<()> {
        let (address, port) = (forward.address.clone(), forward.port);
        drop(forward);
        self.handle
            .cancel_tcpip_forward(address, u32::from(port))
            .await
            .map_err(Error::from)
    }

    /// The server's authentication banner, sanitised, if it sent one.
    #[must_use]
    pub fn banner(&self) -> Option<String> {
        self.shared.lock().ok().and_then(|s| s.banner.clone())
    }

    /// What the server's own list of its host keys (sent after the login,
    /// as OpenSSH's sshd does) would change in `known_hosts`, waiting up to
    /// `wait` for the list. Keys new to `known_hosts` are proven first (the
    /// server signs with each). `None` when nothing would change, or when
    /// no update applies: the server sent no list (in time), proving
    /// failed, the host proved itself with a certificate, the list lacks the
    /// key the server used, or `known_hosts` records the host on lines
    /// shared with other names (patterns, several names), as in OpenSSH.
    /// Only keys of allowed algorithms count. Apply it with
    /// [`KnownHostsStore::apply_update`](crate::hostkeys::KnownHostsStore::apply_update).
    ///
    /// # Errors
    /// `known_hosts` cannot be read.
    pub async fn host_key_update(&self, wait: Duration) -> Result<Option<HostKeyUpdate>> {
        let announced = {
            let listed = || self.shared.lock().ok().and_then(|s| s.announced.clone());
            match listed() {
                Some(k) => k,
                None => {
                    let notified = self.announced.notified();
                    // It may have come in between.
                    if let Some(k) = listed() {
                        k
                    } else {
                        let _ = tokio::time::timeout(wait, notified).await;
                        match listed() {
                            Some(k) => k,
                            None => return Ok(None),
                        }
                    }
                }
            }
        };
        let (used, certified) = match self.shared.lock() {
            Ok(s) => (s.used_key.clone(), s.host_certificate.is_some()),
            Err(_) => return Ok(None),
        };
        let Some(used) = used else { return Ok(None) };
        if certified {
            return Ok(None);
        }
        let policy = &self.algorithms;
        let announced: Vec<PublicKey> = announced
            .into_iter()
            .filter(|k| match k.algorithm() {
                Algorithm::Rsa { .. } => policy.allow_rsa_sha2,
                ref a => policy.allows_key(a),
            })
            .collect();
        if !announced.iter().any(|k| k.key_data() == used.key_data()) {
            return Ok(None);
        }
        let db = self.known_hosts.load()?;
        let Some(recorded) = db.exclusive_keys(&self.host, self.port) else {
            return Ok(None);
        };
        let added: Vec<PublicKey> = announced
            .iter()
            .filter(|k| {
                !recorded.iter().any(|r| r.key_data() == k.key_data()) && !db.is_revoked_key(k)
            })
            .cloned()
            .collect();
        let removed: Vec<PublicKey> = recorded
            .iter()
            .filter(|r| !announced.iter().any(|k| k.key_data() == r.key_data()))
            .cloned()
            .collect();
        if added.is_empty() && removed.is_empty() {
            return Ok(None);
        }
        if !added.is_empty() && self.handle.hostkeys_prove(added.clone()).await.is_err() {
            return Ok(None);
        }
        Ok(Some(HostKeyUpdate {
            host: self.host.clone(),
            port: self.port,
            added,
            removed,
        }))
    }

    /// The host certificate the server was accepted with, if it showed one.
    #[must_use]
    pub fn host_certificate(&self) -> Option<HostCertificateInfo> {
        self.shared
            .lock()
            .ok()
            .and_then(|s| s.host_certificate.clone())
    }

    /// The host key the server was accepted with (`None` before the key
    /// exchange, or when it proved itself with a host certificate; see
    /// [`Self::host_certificate`]).
    #[must_use]
    pub fn host_key(&self) -> Option<PublicKey> {
        let s = self.shared.lock().ok()?;
        if s.host_certificate.is_some() {
            return None;
        }
        s.used_key.clone()
    }

    /// Algorithms negotiated in the latest key exchange.
    #[must_use]
    pub fn negotiated(&self) -> Option<Negotiated> {
        self.shared.lock().ok().and_then(|s| s.negotiated.clone())
    }

    /// Ask which methods the server accepts (sends a `none` request).
    pub async fn auth_methods(&mut self) -> Result<AuthResult> {
        let r = self.handle.authenticate_none(&self.user).await?;
        Ok(AuthResult::from_russh(r))
    }

    /// Password authentication.
    ///
    /// russh copies the password into its own buffers; those copies are not
    /// zeroised. Prefer keys, the agent or keyboard-interactive.
    pub async fn authenticate_password(
        &mut self,
        password: &Zeroizing<String>,
    ) -> Result<AuthResult> {
        let r = self
            .handle
            .authenticate_password(&self.user, password.as_str())
            .await?;
        Ok(AuthResult::from_russh(r))
    }

    /// Hash algorithm to sign with for `key`, or an error if the policy or
    /// the server do not allow it.
    async fn signature_hash(&self, alg: &Algorithm) -> Result<Option<HashAlg>> {
        match alg {
            Algorithm::Rsa { .. } => {
                if !self.algorithms.allow_rsa_sha2 {
                    return Err(Error::AlgorithmNotAllowed(
                        "RSA keys are disabled for this profile".into(),
                    ));
                }
                match self.handle.best_supported_rsa_hash().await? {
                    // Server announced rsa-sha2-*.
                    Some(Some(h)) => Ok(Some(h)),
                    // Server only supports ssh-rsa (SHA-1): never used.
                    Some(None) => Err(Error::AlgorithmNotAllowed(
                        "server only accepts ssh-rsa (SHA-1) signatures".into(),
                    )),
                    // No server-sig-algs: try SHA-512, as OpenSSH does.
                    None => Ok(Some(HashAlg::Sha512)),
                }
            }
            a if self.algorithms.allows_user_key(a) => Ok(None),
            a => Err(Error::AlgorithmNotAllowed(a.to_string())),
        }
    }

    /// Public key authentication with a private key held in memory.
    pub async fn authenticate_key(&mut self, key: Arc<PrivateKey>) -> Result<AuthResult> {
        let hash = self.signature_hash(&key.algorithm()).await?;
        let r = self
            .handle
            .authenticate_publickey(&self.user, PrivateKeyWithHashAlg::new(key, hash))
            .await?;
        Ok(AuthResult::from_russh(r))
    }

    /// Public key authentication with every suitable identity in the agent,
    /// until one succeeds. Identities the policy forbids are skipped.
    pub async fn authenticate_agent(&mut self, agent: &dyn AgentConnector) -> Result<AuthResult> {
        let stream = agent.connect().await?;
        let mut client = AgentClient::connect(stream);
        let identities = client
            .request_identities()
            .await
            .map_err(|e| Error::Agent(e.to_string()))?;
        let mut last = AuthResult::Failure {
            remaining_methods: vec![AuthMethod::PublicKey],
            partial_success: false,
        };
        for id in identities {
            // OpenSSH certificates are not supported yet.
            let AgentIdentity::PublicKey { key, .. } = id else {
                continue;
            };
            let Ok(hash) = self.signature_hash(&key.algorithm()).await else {
                continue;
            };
            let r = self
                .handle
                .authenticate_publickey_with(&self.user, key, hash, &mut client)
                .await
                .map_err(|e| Error::Agent(e.to_string()))?;
            last = AuthResult::from_russh(r);
            match &last {
                AuthResult::Success => return Ok(last),
                AuthResult::Failure {
                    partial_success: true,
                    ..
                } => return Ok(last),
                AuthResult::Failure {
                    remaining_methods, ..
                } if !remaining_methods.contains(&AuthMethod::PublicKey) => return Ok(last),
                AuthResult::Failure { .. } => {}
            }
        }
        Ok(last)
    }

    /// Keyboard-interactive authentication. Server text is sanitised before
    /// it reaches `prompter`.
    pub async fn authenticate_keyboard_interactive(
        &mut self,
        prompter: &dyn KbdInteractivePrompter,
    ) -> Result<AuthResult> {
        let mut reply = self
            .handle
            .authenticate_keyboard_interactive_start(&self.user, None)
            .await?;
        loop {
            match reply {
                KeyboardInteractiveAuthResponse::Success => return Ok(AuthResult::Success),
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    return Ok(AuthResult::Failure {
                        remaining_methods: remaining_methods.iter().map(AuthMethod::from).collect(),
                        partial_success,
                    });
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    let request = KbdRequest {
                        name: sanitize::single_line(&name),
                        instructions: sanitize::multi_line(&instructions),
                        prompts: prompts
                            .iter()
                            .map(|p| KbdPrompt {
                                prompt: sanitize::single_line(&p.prompt),
                                echo: p.echo,
                            })
                            .collect(),
                    };
                    let answers = if request.prompts.is_empty() {
                        Vec::new()
                    } else {
                        prompter
                            .respond(&request)
                            .await
                            .ok_or(Error::AuthCancelled)?
                    };
                    if answers.len() != request.prompts.len() {
                        return Err(Error::WrongAnswerCount {
                            expected: request.prompts.len(),
                            got: answers.len(),
                        });
                    }
                    let answers = answers.iter().map(|a| a.as_str().to_owned()).collect();
                    reply = self
                        .handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await?;
                }
            }
        }
    }

    /// Open a session channel with a PTY and start the user's shell.
    pub async fn open_shell(&self, pty: &PtyRequest) -> Result<Channel> {
        self.open_shell_with(pty, false).await
    }

    /// [`open_shell`](Self::open_shell), asking the server to forward the
    /// agent to it when `forward_agent` is set (`auth-agent-req@openssh.com`,
    /// sent before the shell starts, as OpenSSH does). The server's agent
    /// channels are refused until [`accept_agent_forwarding`](Self::accept_agent_forwarding)
    /// is called.
    pub async fn open_shell_with(&self, pty: &PtyRequest, forward_agent: bool) -> Result<Channel> {
        self.open_session(
            None,
            Some(pty),
            &ChannelOptions::default().with_agent(forward_agent),
        )
        .await
    }

    /// Open a session channel: ask for what `options` names, then a PTY if
    /// given, then start `command`, or the user's shell without one.
    /// Forwarding requests ask for no answer (as OpenSSH's agent request):
    /// a server that does not forward just never opens such a channel. The
    /// server's agent and X11 channels are refused until
    /// [`accept_agent_forwarding`](Self::accept_agent_forwarding) and
    /// [`accept_x11`](Self::accept_x11) are called.
    pub async fn open_session(
        &self,
        command: Option<&str>,
        pty: Option<&PtyRequest>,
        options: &ChannelOptions,
    ) -> Result<Channel> {
        let channel = self.handle.channel_open_session().await?;
        if options.forward_agent {
            channel.agent_forward(false).await?;
        }
        if let Some(x) = &options.x11 {
            channel
                .request_x11(
                    false,
                    false,
                    x.protocol.as_str(),
                    x.cookie_hex.as_str(),
                    x.screen,
                )
                .await?;
        }
        if let Some(pty) = pty {
            pty.request(&channel).await?;
        }
        match command {
            Some(c) => channel.exec(true, c).await?,
            None => channel.request_shell(true).await?,
        }
        Ok(Channel::new(channel))
    }

    /// Accept the server's X11 channels from now on, as
    /// [`accept_agent_forwarding`](Self::accept_agent_forwarding) does for
    /// agent channels. Each [`X11Connection`] carries the cookie of the
    /// [`X11Request`] in its first bytes: check it.
    pub fn accept_x11(&self) -> tokio::sync::mpsc::Receiver<X11Connection> {
        let (tx, rx) = tokio::sync::mpsc::channel(X11_QUEUE);
        if let Ok(mut s) = self.shared.lock() {
            s.x11_forward = Some(tx);
        }
        rx
    }

    /// Accept the server's agent channels from now on: each one comes out
    /// of the returned receiver, a few at most waiting (more are refused).
    /// Calling it again hands later channels to the new receiver; dropping
    /// the receiver refuses them again. Every channel speaks the agent
    /// protocol on behalf of programs on the server; answer it with care
    /// (fero-core answers nothing on it).
    pub fn accept_agent_forwarding(&self) -> tokio::sync::mpsc::Receiver<BoxedAgentStream> {
        let (tx, rx) = tokio::sync::mpsc::channel(AGENT_QUEUE);
        if let Ok(mut s) = self.shared.lock() {
            s.agent_forward = Some(tx);
        }
        rx
    }

    /// Open an SFTP session on a new channel of this connection.
    ///
    /// # Errors
    /// If the server refuses the `sftp` subsystem, or SFTP fails to start.
    pub async fn open_sftp(&self) -> Result<crate::sftp::Sftp> {
        let channel = self.handle.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        crate::sftp::Sftp::start(channel.into_stream()).await
    }

    /// Open a session channel and run `command`, optionally with a PTY.
    pub async fn open_exec(&self, command: &str, pty: Option<&PtyRequest>) -> Result<Channel> {
        self.open_exec_with(command, pty, false).await
    }

    /// [`open_exec`](Self::open_exec), asking for agent forwarding as
    /// [`open_shell_with`](Self::open_shell_with) does.
    pub async fn open_exec_with(
        &self,
        command: &str,
        pty: Option<&PtyRequest>,
        forward_agent: bool,
    ) -> Result<Channel> {
        self.open_session(
            Some(command),
            pty,
            &ChannelOptions::default().with_agent(forward_agent),
        )
        .await
    }

    /// Run `command` without a PTY and collect its output.
    pub async fn exec(&self, command: &str) -> Result<ExecOutput> {
        let mut channel = self.open_exec(command, None).await?;
        let mut out = ExecOutput::default();
        while let Some(event) = channel.next_event().await {
            match event {
                ChannelEvent::Data(d) => out.stdout.extend_from_slice(&d),
                ChannelEvent::ExtendedData { data, .. } => out.stderr.extend_from_slice(&data),
                ChannelEvent::ExitStatus(s) => out.exit_status = Some(s),
                ChannelEvent::ExitSignal { signal, .. } => out.exit_signal = Some(signal),
                ChannelEvent::Eof => {}
            }
        }
        Ok(out)
    }

    /// How the connection ended (`None` while it is open, or after
    /// [`Session::disconnect`]). A jump host's end counts as this
    /// connection's.
    #[must_use]
    pub fn end_reason(&self) -> Option<SessionEnd> {
        let own = self.shared.lock().ok().and_then(|s| s.end.clone());
        own.or_else(|| self.via.as_ref().and_then(|v| v.end_reason()))
            .or_else(|| {
                // Closed without a word from russh: the transport went.
                self.is_closed()
                    .then(|| SessionEnd::Lost("the connection closed".into()))
            })
    }

    /// `true` once the connection is closed, or a jump host it runs
    /// through is.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.handle.is_closed() || self.via.as_ref().is_some_and(|v| v.is_closed())
    }

    /// Close the connection.
    pub async fn disconnect(&self) -> Result<()> {
        self.handle
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await?;
        Ok(())
    }
}

/// Output of [`Session::exec`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    /// Standard output.
    pub stdout: Vec<u8>,
    /// Standard error.
    pub stderr: Vec<u8>,
    /// Exit status, if the server sent one.
    pub exit_status: Option<u32>,
    /// Signal name, if the command was killed by a signal.
    pub exit_signal: Option<String>,
}

/// PTY parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PtyRequest {
    /// `TERM` value, for example `xterm-256color`.
    pub term: String,
    /// Columns.
    pub cols: u32,
    /// Rows.
    pub rows: u32,
    /// Width in pixels (0 if unknown).
    pub pixel_width: u32,
    /// Height in pixels (0 if unknown).
    pub pixel_height: u32,
}

impl PtyRequest {
    /// An `xterm-256color` PTY of `cols` × `rows`.
    #[must_use]
    pub fn new(cols: u32, rows: u32) -> Self {
        Self {
            term: "xterm-256color".into(),
            cols,
            rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    async fn request(&self, channel: &russh::Channel<client::Msg>) -> Result<()> {
        channel
            .request_pty(
                true,
                &self.term,
                self.cols,
                self.rows,
                self.pixel_width,
                self.pixel_height,
                &[],
            )
            .await?;
        Ok(())
    }
}

/// Run `f`, failing with [`Error::Timeout`] after `limit`.
async fn with_timeout<T>(
    limit: Option<Duration>,
    host: &str,
    f: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    match limit {
        Some(d) => tokio::time::timeout(d, f).await.unwrap_or_else(|_| {
            Err(Error::Timeout {
                host: sanitize::single_line(host),
                seconds: d.as_secs(),
            })
        }),
        None => f.await,
    }
}

/// `addr:port`, `[v6]:port`, or `addr (any port)` for port 0.
fn listen_name(address: &str, port: u16) -> String {
    let addr = if address.contains(':') {
        format!("[{address}]")
    } else {
        address.to_owned()
    };
    if port == 0 {
        format!("{addr} (any port)")
    } else {
        format!("{addr}:{port}")
    }
}

fn tunnel_failure(reason: &russh::ChannelOpenFailure) -> &'static str {
    match reason {
        russh::ChannelOpenFailure::AdministrativelyProhibited => {
            "not allowed (port forwarding may be disabled on the server)"
        }
        russh::ChannelOpenFailure::ConnectFailed => "connection failed",
        russh::ChannelOpenFailure::UnknownChannelType => "not supported by the server",
        russh::ChannelOpenFailure::ResourceShortage => "the server is out of resources",
        russh::ChannelOpenFailure::Other { .. } => "refused",
    }
}

/// Something that happened on a channel.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelEvent {
    /// Output (stdout, or the PTY).
    Data(Vec<u8>),
    /// Extended data; `ext == 1` is stderr.
    ExtendedData {
        /// The bytes.
        data: Vec<u8>,
        /// Extended data type.
        ext: u32,
    },
    /// The server will send no more data.
    Eof,
    /// The remote command exited.
    ExitStatus(u32),
    /// The remote command was killed by a signal.
    ExitSignal {
        /// Signal name, for example `TERM`.
        signal: String,
        /// Sanitised error message.
        message: String,
    },
}

/// A session channel (shell or command).
pub struct Channel {
    reader: ChannelReader,
    writer: ChannelWriter,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel").finish_non_exhaustive()
    }
}

impl Channel {
    fn new(channel: russh::Channel<client::Msg>) -> Self {
        let (read, write) = channel.split();
        Self {
            reader: ChannelReader { inner: read },
            writer: ChannelWriter { inner: write },
        }
    }

    /// Wait for the next event. `None` when the channel is closed.
    pub async fn next_event(&mut self) -> Option<ChannelEvent> {
        self.reader.next_event().await
    }

    /// Send input.
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        self.writer.write(data).await
    }

    /// Tell the server the terminal size changed.
    pub async fn resize(
        &self,
        cols: u32,
        rows: u32,
        pixel_width: u32,
        pixel_height: u32,
    ) -> Result<()> {
        self.writer
            .resize(cols, rows, pixel_width, pixel_height)
            .await
    }

    /// Send EOF.
    pub async fn eof(&self) -> Result<()> {
        self.writer.eof().await
    }

    /// Close the channel.
    pub async fn close(&self) -> Result<()> {
        self.writer.close().await
    }

    /// Split into a reader and a writer, to use them from different tasks.
    #[must_use]
    pub fn split(self) -> (ChannelReader, ChannelWriter) {
        (self.reader, self.writer)
    }
}

/// Reading half of a [`Channel`].
pub struct ChannelReader {
    inner: russh::ChannelReadHalf,
}

impl std::fmt::Debug for ChannelReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelReader").finish_non_exhaustive()
    }
}

impl ChannelReader {
    /// Wait for the next event. `None` when the channel is closed.
    pub async fn next_event(&mut self) -> Option<ChannelEvent> {
        loop {
            let msg = self.inner.wait().await?;
            let event = match msg {
                ChannelMsg::Data { data } => ChannelEvent::Data(data.to_vec()),
                ChannelMsg::ExtendedData { data, ext } => ChannelEvent::ExtendedData {
                    data: data.to_vec(),
                    ext,
                },
                ChannelMsg::Eof => ChannelEvent::Eof,
                ChannelMsg::Close => return None,
                ChannelMsg::ExitStatus { exit_status } => ChannelEvent::ExitStatus(exit_status),
                ChannelMsg::ExitSignal {
                    signal_name,
                    error_message,
                    ..
                } => ChannelEvent::ExitSignal {
                    signal: sanitize::single_line(&format!("{signal_name:?}")),
                    message: sanitize::single_line(&error_message),
                },
                _ => continue,
            };
            return Some(event);
        }
    }
}

/// Writing half of a [`Channel`].
pub struct ChannelWriter {
    inner: russh::ChannelWriteHalf<client::Msg>,
}

impl std::fmt::Debug for ChannelWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelWriter").finish_non_exhaustive()
    }
}

impl ChannelWriter {
    /// Send input.
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        self.inner.data(data).await?;
        Ok(())
    }

    /// Tell the server the terminal size changed.
    pub async fn resize(
        &self,
        cols: u32,
        rows: u32,
        pixel_width: u32,
        pixel_height: u32,
    ) -> Result<()> {
        self.inner
            .window_change(cols, rows, pixel_width, pixel_height)
            .await?;
        Ok(())
    }

    /// Send EOF.
    pub async fn eof(&self) -> Result<()> {
        self.inner.eof().await?;
        Ok(())
    }

    /// Close the channel.
    pub async fn close(&self) -> Result<()> {
        self.inner.close().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names<T: AsRef<str>>(v: &[T]) -> Vec<&str> {
        v.iter().map(AsRef::as_ref).collect()
    }

    #[test]
    fn default_policy_is_modern_only() {
        let p = AlgorithmPolicy::default().preferred(&[]);
        let kex = names(&p.kex);
        assert_eq!(kex[0], "mlkem768x25519-sha256");
        assert!(kex.contains(&"curve25519-sha256"));
        assert!(kex.contains(&"kex-strict-c-v00@openssh.com"));
        assert!(!kex.iter().any(|k| k.starts_with("diffie-hellman")));
        assert!(!kex.iter().any(|k| k.starts_with("ecdh-sha2")));
        let ciphers = names(&p.cipher);
        assert!(
            !ciphers
                .iter()
                .any(|c| c.contains("cbc") || c.contains("ctr"))
        );
        assert!(!p.key.iter().any(|a| matches!(a, Algorithm::Rsa { .. })));
        assert_eq!(names(&p.compression), vec!["none"]);
    }

    #[test]
    fn legacy_comes_after_the_modern_set_and_still_bans_the_broken() {
        let p = AlgorithmPolicy::default().with_legacy(true).preferred(&[]);
        let kex = names(&p.kex);
        assert_eq!(kex[0], "mlkem768x25519-sha256");
        let first_old = kex.iter().position(|k| k.starts_with("ecdh-sha2")).unwrap();
        assert!(first_old > kex.iter().position(|k| *k == "curve25519-sha256").unwrap());
        // The extension markers stay last.
        assert_eq!(kex[kex.len() - 1], "kex-strict-c-v00@openssh.com");
        let all: Vec<&str> = [names(&p.kex), names(&p.cipher), names(&p.mac)].concat();
        for n in &all {
            assert!(
                !(n.contains("sha1") || n.contains("cbc") || n.contains("dss") || *n == "ssh-rsa"),
                "{n}"
            );
        }
        assert_eq!(names(&p.cipher)[0], "chacha20-poly1305@openssh.com");
        assert!(names(&p.cipher).contains(&"aes128-ctr"));
        for n in LEGACY_ALGORITHMS {
            assert!(all.contains(n), "{n} offered");
            assert!(is_legacy(n));
        }
        assert!(!is_legacy("curve25519-sha256") && !is_legacy("aes256-gcm@openssh.com"));
        let n = Negotiated {
            kex: "ecdh-sha2-nistp256".into(),
            host_key: "ssh-ed25519".into(),
            cipher: "aes128-ctr".into(),
            mac: "hmac-sha2-256-etm@openssh.com".into(),
        };
        assert_eq!(n.legacy(), ["ecdh-sha2-nistp256", "aes128-ctr"]);
    }

    #[test]
    fn rsa_sha2_is_opt_in_and_sha1_never() {
        let p = AlgorithmPolicy::default()
            .with_rsa_sha2(true)
            .preferred(&[]);
        assert!(p.key.contains(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha512)
        }));
        assert!(p.key.contains(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha256)
        }));
        assert!(!p.key.contains(&Algorithm::Rsa { hash: None }));
    }

    #[test]
    fn known_host_key_types_come_first() {
        let known = [Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        }];
        let p = AlgorithmPolicy::default().preferred(&known);
        assert_eq!(p.key[0], known[0]);
        assert_eq!(p.key[1], Algorithm::Ed25519);
    }
}
