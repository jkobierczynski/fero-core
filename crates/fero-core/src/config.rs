// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Session profiles: the saved connections both apps show in their session
//! managers.
//!
//! This module only defines the model and its `serde` representation. Where
//! the list is stored is up to the application, through
//! [`Storage`](crate::traits::Storage) with
//! [`StorageKey::Profiles`](crate::traits::StorageKey::Profiles). Passwords
//! are never part of a profile; secrets live in a
//! [`Secrets`](crate::traits::Secrets) store.
//!
//! Unknown fields are ignored when reading, so a profile list written by a
//! newer version still loads.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::forward::{Forward, ForwardError, MAX_FORWARDS};
use crate::serial::LineSettings;
use crate::ssh::{AlgorithmPolicy, ConnectOptions};

/// How a profile authenticates first. If that fails and the server offers
/// them, the application may fall back to keyboard-interactive or password
/// prompts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum AuthPreference {
    /// The system SSH agent.
    #[default]
    Agent,
    /// A private key file. `path` is exactly what the user entered (it may
    /// start with `~`); the application resolves it.
    KeyFile {
        /// Path to the private key.
        path: String,
    },
    /// Ask for a password on every connect. It is never stored.
    Password,
    /// Keyboard-interactive (one-time codes, PAM prompts).
    KeyboardInteractive,
}

/// The most jump hosts a connection may go through.
pub const MAX_JUMPS: usize = 8;

/// A jump host (SSH ProxyJump) a profile connects through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum JumpHost {
    /// A saved profile, by id. Its user, port, authentication and
    /// algorithm settings are used, and its own jump hosts are passed
    /// through first.
    Profile(String),
    /// `user@host:port` as typed (see [`Profile::parse_destination`]).
    /// Without a user, the user of the profile being connected is used.
    /// Authenticates with the agent; the application may fall back to
    /// prompts.
    Destination(String),
}

/// One saved connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Profile {
    /// Stable identifier, see [`Profile::new_id`].
    pub id: String,
    /// Display name.
    pub name: String,
    /// Optional group (folder) in the session manager.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    /// Host name or address.
    pub host: String,
    /// TCP port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Remote user name.
    pub user: String,
    /// First authentication method to try.
    #[serde(default)]
    pub auth: AuthPreference,
    /// Allow RSA keys with SHA-2 signatures (rsa-sha2-256/512). Off by
    /// default; `ssh-rsa` with SHA-1 is never allowed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_rsa_sha2: bool,
    /// Also offer older algorithms (ECDH over NIST curves, DH groups 14/16/18,
    /// AES-CTR, plain HMAC-SHA2) for servers with nothing newer. Off by
    /// default; still no SHA-1, CBC or DSA.
    #[serde(default, skip_serializing_if = "is_false")]
    pub legacy_algorithms: bool,
    /// Keepalive interval in seconds; 0 turns keepalives off.
    #[serde(default = "default_keepalive")]
    pub keepalive_secs: u32,
    /// Attach to (or create) this tmux session in control mode on connect,
    /// so tmux windows and panes become tabs and splits, and a reconnect
    /// reattaches. Empty: start a normal shell.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tmux_session: String,
    /// Jump hosts to connect through, in order: the first is reached
    /// directly, each next one through the previous, and this profile's
    /// host through the last. See [`ProfileList::jump_chain`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jump: Vec<JumpHost>,
    /// A SOCKS 5 or HTTP proxy to reach the host through. A profile has a
    /// proxy or jump hosts, not both; a proxy on the first jump host's
    /// profile is used to reach that jump host. See [`crate::proxy`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<crate::proxy::ProxyServer>,
    /// A `ProxyCommand` from `~/.ssh/config` that fero-core could not read
    /// as a proxy: the program and its arguments, tokens not filled in
    /// (see [`crate::ssh_config::expand_proxy_command`]). Never saved:
    /// only a host from the config has one, and fero-core runs nothing;
    /// an application may run it after the user allows it.
    #[serde(skip)]
    pub proxy_command: Vec<String>,
    /// Port forwards started on connect. See [`Forward`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<Forward>,
    /// Log in again by itself when the connection drops (not when the
    /// shell exits or the server ends the session). On by default.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub auto_reconnect: bool,
    /// Keep `known_hosts` up to date with the host keys the server lists
    /// after the login (OpenSSH's `UpdateHostKeys`): new keys once the
    /// server proved it holds them, and keys it no longer has removed. See
    /// [`Session::host_key_update`](crate::ssh::Session::host_key_update).
    /// On by default, as in OpenSSH.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub update_host_keys: bool,
    /// Look the host key up in DNS (SSHFP records, OpenSSH's
    /// `VerifyHostKeyDNS`). See [`crate::sshfp`]. Off by default.
    #[serde(default, skip_serializing_if = "VerifyHostKeyDns::is_no")]
    pub verify_host_key_dns: VerifyHostKeyDns,
    /// Keep a log of the session's terminal output from the moment it
    /// connects. Where and how is up to the application. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_session: bool,
    /// Forward the SSH agent to the host (`ForwardAgent`): programs there
    /// may ask it for signatures. Off by default. fero-core only accepts
    /// the server's agent channels when the application asks for them
    /// ([`Session::accept_agent_forwarding`](crate::ssh::Session::accept_agent_forwarding));
    /// what is answered on them is up to the application.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_agent: bool,
    /// Forward X11 to the local display (`ForwardX11`): X programs started
    /// on the server show here, and can see what other X programs here
    /// show and type. Off by default. fero-core only accepts the server's
    /// X11 channels when the application asks for them
    /// ([`Session::accept_x11`](crate::ssh::Session::accept_x11)).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_x11: bool,
    /// What the connection is for once logged in: a terminal (the
    /// default) or file transfer only. See [`Kind`].
    #[serde(default, skip_serializing_if = "Kind::is_terminal")]
    pub kind: Kind,
    /// Where the login password comes from instead of the prompt: a
    /// password manager's command line (1Password's `op`, Bitwarden's
    /// `bw`, KeePassXC's `keepassxc-cli`, `pass`), of which the first line
    /// it prints is the password. Empty: ask. fero-core never runs it; the
    /// application splits it into a program and arguments (no shell), and
    /// runs it only after the user allowed the line.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password_command: String,
    /// How the serial line is set up, for a [`Kind::Serial`] profile
    /// (whose port is in [`Profile::host`]). Written like
    /// `115200,8N1,rtscts`; see [`crate::serial`].
    #[serde(default, skip_serializing_if = "LineSettings::is_default")]
    pub serial: LineSettings,
    /// The server program a [`Kind::Mosh`] profile starts over SSH: a name
    /// looked up in the remote `PATH`, or a path. Empty: `mosh-server`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mosh_server: String,
    /// Tags, for finding connections and for the rules (theme, security)
    /// an application applies by tag; compared without regard to case.
    /// A host in `~/.ssh/config` gets its `Tag` (OpenSSH 9.4+). At most
    /// [`MAX_TAGS`], each a word of up to [`MAX_TAG_LEN`] characters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// The most tags a profile may have.
pub const MAX_TAGS: usize = 32;
/// The longest tag, in characters.
pub const MAX_TAG_LEN: usize = 64;

/// Whether `tag` is usable: not empty, at most [`MAX_TAG_LEN`]
/// characters, without whitespace or control characters.
#[must_use]
pub fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.chars().count() <= MAX_TAG_LEN
        && !tag.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// What a connection opens once logged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Kind {
    /// A shell in a terminal (or the profile's tmux session).
    #[default]
    Terminal,
    /// File transfer only: no shell is asked for, only SFTP channels (and
    /// the profile's forwards). For accounts that can only move files
    /// (`ForceCommand internal-sftp`), as `sftp://` addresses open.
    Sftp,
    /// A terminal on a serial port, not SSH: [`Profile::host`] is the
    /// port (`COM3`, `/dev/ttyUSB0`) and [`Profile::serial`] the line.
    /// The SSH fields are not used.
    Serial,
    /// A Telnet terminal (RFC 854), not SSH, for old network gear and
    /// console servers: [`Profile::host`] and [`Profile::port`] (23 by
    /// default). Nothing is encrypted; the application should say so.
    /// The other SSH fields are not used.
    Telnet,
    /// A Mosh terminal (mobile shell): SSH logs in with the profile's SSH
    /// fields and starts `mosh-server` ([`Profile::mosh_server`]), then
    /// the terminal runs over encrypted UDP that survives roaming and
    /// sleep. No forwards, agent or SFTP: only the terminal.
    Mosh,
    /// A Windows remote desktop (RDP) on [`Profile::host`] and
    /// [`Profile::port`] (3389 by default); [`Profile::user`] is the
    /// desktop's user name (asked for when empty). With jump hosts the
    /// desktop is reached through the last one's SSH connection; without,
    /// directly. The other SSH fields are not used.
    Rdp,
    /// A VNC desktop on [`Profile::host`] and [`Profile::port`] (5900 by
    /// default), reached as an [`Kind::Rdp`] one is. Not encrypted unless
    /// through jump hosts; the application should say so.
    Vnc,
    /// SSH tunnels only: log in and run the profile's forwards, with no
    /// shell (`ssh -N`, `SessionType none`).
    Tunnels,
    /// A terminal on this computer, not a connection: [`Profile::host`]
    /// is the program to run (empty: the user's login shell). No network,
    /// so none of the other fields are used.
    Local,
}

impl Kind {
    /// The default, a terminal.
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
    pub fn is_terminal(&self) -> bool {
        *self == Self::Terminal
    }

    /// Whether the connection is SSH (a terminal or SFTP), so the SSH
    /// fields apply.
    #[must_use]
    pub fn is_ssh(self) -> bool {
        matches!(self, Self::Terminal | Self::Sftp | Self::Tunnels)
    }

    /// Whether logging in is SSH, so the SSH fields (user, authentication,
    /// host keys, jump hosts) apply: SSH itself, and Mosh's bootstrap.
    #[must_use]
    pub fn logs_in_with_ssh(self) -> bool {
        matches!(
            self,
            Self::Terminal | Self::Sftp | Self::Tunnels | Self::Mosh
        )
    }

    /// Whether the connection is a remote desktop (RDP or VNC).
    #[must_use]
    pub fn is_desktop(self) -> bool {
        matches!(self, Self::Rdp | Self::Vnc)
    }

    /// The port a connection of this kind usually has.
    #[must_use]
    pub fn default_port(self) -> u16 {
        match self {
            Self::Telnet => 23,
            Self::Rdp => 3389,
            Self::Vnc => 5900,
            Self::Serial | Self::Local => 0,
            _ => 22,
        }
    }
}

/// Whether to look host keys up in DNS (SSHFP), as OpenSSH's
/// `VerifyHostKeyDNS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerifyHostKeyDns {
    /// Do not look.
    #[default]
    No,
    /// Look, and show what DNS says when asking about an unknown key.
    Ask,
    /// Look; a match DNSSEC validated is trusted without asking for a key
    /// not yet known. Anything else is shown when asking.
    Yes,
}

impl VerifyHostKeyDns {
    fn is_no(&self) -> bool {
        *self == Self::No
    }
}

fn yes() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_true(b: &bool) -> bool {
    *b
}

fn default_port() -> u16 {
    22
}

fn default_keepalive() -> u32 {
    30
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_false(b: &bool) -> bool {
    !*b
}

/// Why a profile is not usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileError {
    /// A tag is empty, too long, or has whitespace or control characters.
    #[error("the tag {0:?} is not valid (one word of at most 64 characters)")]
    InvalidTag(String),
    /// More than [`MAX_TAGS`] tags.
    #[error("too many tags (at most {MAX_TAGS})")]
    TooManyTags,
    /// The host is empty.
    #[error("the host is empty")]
    EmptyHost,
    /// The host contains whitespace, control characters or starts with `-`.
    #[error("the host name is not valid")]
    InvalidHost,
    /// The user name is empty.
    #[error("the user name is empty")]
    EmptyUser,
    /// The user name contains control characters.
    #[error("the user name is not valid")]
    InvalidUser,
    /// Port 0.
    #[error("the port must be between 1 and 65535")]
    InvalidPort,
    /// A key-file profile without a path.
    #[error("no key file given")]
    EmptyKeyPath,
    /// The tmux session name has characters other than letters, digits,
    /// `-` and `_`.
    #[error("a tmux session name may only use letters, digits, - and _")]
    InvalidTmuxSession,
    /// A jump host is not usable.
    #[error("jump host {hop}: {problem}")]
    InvalidJump {
        /// The jump host as written (a profile name or a destination).
        hop: String,
        /// What is wrong with it.
        problem: Box<ProfileError>,
    },
    /// A jump host names a saved profile that does not exist (any more).
    #[error("a jump host is a saved session that no longer exists (id {0})")]
    JumpNotFound(String),
    /// The jump hosts lead back to a host already on the route.
    #[error("the jump hosts form a loop through {0}")]
    JumpLoop(String),
    /// More than [`MAX_JUMPS`] jump hosts.
    #[error("too many jump hosts (at most {MAX_JUMPS})")]
    TooManyJumps,
    /// A port forward is not usable.
    #[error("port forward {forward}: {problem}")]
    InvalidForward {
        /// The forward as text (see [`Forward::spec`]).
        forward: String,
        /// What is wrong with it.
        problem: ForwardError,
    },
    /// Two forwards listen on the same address and port.
    #[error("two port forwards listen on {0}")]
    DuplicateForward(String),
    /// More than [`MAX_FORWARDS`] port forwards.
    #[error("too many port forwards (at most {MAX_FORWARDS})")]
    TooManyForwards,
    /// The proxy cannot be used (its host or user name).
    #[error("the proxy is not valid")]
    InvalidProxy,
    /// Both a proxy and jump hosts; give the first jump host the proxy.
    #[error(
        "a session goes through a proxy or jump hosts, not both (give the first jump host the proxy)"
    )]
    ProxyAndJump,
    /// A jump host after the first has a proxy, which would not be used.
    #[error("jump host {0} has a proxy, but only the first jump host is reached through one")]
    ProxyNotFirst(String),
    /// The password command holds a line break or another control
    /// character.
    #[error("the password command must be one line")]
    InvalidPasswordCommand,
    /// A serial profile's port is not `COM1`..`COM256` or a `/dev/` path.
    #[error("the serial port must be COM1 to COM256 or a /dev/ path")]
    InvalidSerialPort,
    /// A Mosh profile's server program holds a control character.
    #[error("the mosh server program must be one line")]
    InvalidMoshServer,
}

impl Profile {
    /// A new profile with a fresh id, port 22, agent authentication and a
    /// 30-second keepalive.
    #[must_use]
    pub fn new(name: impl Into<String>, host: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            id: Self::new_id(),
            name: name.into(),
            group: String::new(),
            host: host.into(),
            port: 22,
            user: user.into(),
            auth: AuthPreference::Agent,
            allow_rsa_sha2: false,
            legacy_algorithms: false,
            keepalive_secs: default_keepalive(),
            tmux_session: String::new(),
            jump: Vec::new(),
            proxy: None,
            proxy_command: Vec::new(),
            forwards: Vec::new(),
            forward_agent: false,
            forward_x11: false,
            auto_reconnect: true,
            update_host_keys: true,
            verify_host_key_dns: VerifyHostKeyDns::No,
            log_session: false,
            kind: Kind::Terminal,
            password_command: String::new(),
            serial: LineSettings::default(),
            mosh_server: String::new(),
            tags: Vec::new(),
        }
    }

    /// A serial console profile: `port` (`COM3`, `/dev/ttyUSB0`) with
    /// `settings`.
    #[must_use]
    pub fn serial(
        name: impl Into<String>,
        port: impl Into<String>,
        settings: LineSettings,
    ) -> Self {
        let mut p = Self::new(name, port, "");
        p.kind = Kind::Serial;
        p.serial = settings;
        p.auto_reconnect = false;
        p
    }

    /// A Telnet profile for `host` on `port` (usually 23).
    #[must_use]
    pub fn telnet(name: impl Into<String>, host: impl Into<String>, port: u16) -> Self {
        let mut p = Self::new(name, host, "");
        p.kind = Kind::Telnet;
        p.port = port;
        p.auto_reconnect = false;
        p
    }

    /// A Mosh profile: SSH as `user` on `host:port` to start the server.
    #[must_use]
    pub fn mosh(name: impl Into<String>, host: impl Into<String>, user: impl Into<String>) -> Self {
        let mut p = Self::new(name, host, user);
        p.kind = Kind::Mosh;
        p
    }

    /// A remote desktop profile of `kind` ([`Kind::Rdp`] or
    /// [`Kind::Vnc`]) on `host` at the kind's usual port.
    #[must_use]
    pub fn desktop(
        name: impl Into<String>,
        kind: Kind,
        host: impl Into<String>,
        user: impl Into<String>,
    ) -> Self {
        let mut p = Self::new(name, host, user);
        p.kind = kind;
        p.port = kind.default_port();
        p
    }

    /// The program a Mosh profile starts on the host.
    #[must_use]
    pub fn mosh_server_program(&self) -> &str {
        let s = self.mosh_server.trim();
        if s.is_empty() { "mosh-server" } else { s }
    }

    /// A random 128-bit identifier as 32 hex digits.
    ///
    /// # Panics
    /// If the operating system's random number generator fails.
    #[must_use]
    pub fn new_id() -> String {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).expect("OS random number generator");
        data_encoding::HEXLOWER.encode(&b)
    }

    /// Check the fields a connection needs.
    ///
    /// # Errors
    /// The first problem found.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.tags.len() > MAX_TAGS {
            return Err(ProfileError::TooManyTags);
        }
        if let Some(t) = self.tags.iter().find(|t| !valid_tag(t)) {
            return Err(ProfileError::InvalidTag(
                t.chars().take(MAX_TAG_LEN).collect(),
            ));
        }
        match self.kind {
            Kind::Local => {
                return if self.host.chars().any(char::is_control) {
                    Err(ProfileError::InvalidHost)
                } else {
                    Ok(())
                };
            }
            Kind::Serial => {
                return if self.host.trim().is_empty() {
                    Err(ProfileError::EmptyHost)
                } else if crate::serial::valid_port(&self.host) {
                    Ok(())
                } else {
                    Err(ProfileError::InvalidSerialPort)
                };
            }
            Kind::Telnet => {
                let host = self.host.trim();
                if host.is_empty() {
                    return Err(ProfileError::EmptyHost);
                }
                if host.starts_with('-')
                    || host.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(ProfileError::InvalidHost);
                }
                if self.user.chars().any(char::is_control) {
                    return Err(ProfileError::InvalidUser);
                }
                return if self.port == 0 {
                    Err(ProfileError::InvalidPort)
                } else {
                    Ok(())
                };
            }
            Kind::Mosh => {
                if self.mosh_server.chars().any(char::is_control) {
                    return Err(ProfileError::InvalidMoshServer);
                }
            }
            Kind::Rdp | Kind::Vnc => {
                let host = self.host.trim();
                if host.is_empty() {
                    return Err(ProfileError::EmptyHost);
                }
                if host.starts_with('-')
                    || host.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(ProfileError::InvalidHost);
                }
                if self.user.chars().any(char::is_control) {
                    return Err(ProfileError::InvalidUser);
                }
                if self.port == 0 {
                    return Err(ProfileError::InvalidPort);
                }
                if self.jump.len() > MAX_JUMPS {
                    return Err(ProfileError::TooManyJumps);
                }
                for hop in &self.jump {
                    if let JumpHost::Destination(d) = hop {
                        Self::parse_destination(d, "").validate().map_err(|e| {
                            ProfileError::InvalidJump {
                                hop: d.clone(),
                                problem: Box::new(e),
                            }
                        })?;
                    }
                }
                return Ok(());
            }
            Kind::Terminal | Kind::Sftp | Kind::Tunnels => {}
        }
        let host = self.host.trim();
        if host.is_empty() {
            return Err(ProfileError::EmptyHost);
        }
        if host.starts_with('-') || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ProfileError::InvalidHost);
        }
        if self.user.trim().is_empty() {
            return Err(ProfileError::EmptyUser);
        }
        if self.user.chars().any(char::is_control) {
            return Err(ProfileError::InvalidUser);
        }
        if self.port == 0 {
            return Err(ProfileError::InvalidPort);
        }
        if let AuthPreference::KeyFile { path } = &self.auth
            && path.trim().is_empty()
        {
            return Err(ProfileError::EmptyKeyPath);
        }
        if !self
            .tmux_session
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ProfileError::InvalidTmuxSession);
        }
        if self.password_command.chars().any(char::is_control) {
            return Err(ProfileError::InvalidPasswordCommand);
        }
        if self.jump.len() > MAX_JUMPS {
            return Err(ProfileError::TooManyJumps);
        }
        if let Some(proxy) = &self.proxy {
            if !proxy.is_valid() {
                return Err(ProfileError::InvalidProxy);
            }
            if !self.jump.is_empty() {
                return Err(ProfileError::ProxyAndJump);
            }
        }
        if !self.proxy_command.is_empty() && (self.proxy.is_some() || !self.jump.is_empty()) {
            return Err(ProfileError::ProxyAndJump);
        }
        for hop in &self.jump {
            if let JumpHost::Destination(d) = hop {
                Self::parse_destination(d, &self.user)
                    .validate()
                    .map_err(|e| ProfileError::InvalidJump {
                        hop: d.clone(),
                        problem: Box::new(e),
                    })?;
            }
        }
        if self.forwards.len() > MAX_FORWARDS {
            return Err(ProfileError::TooManyForwards);
        }
        let mut listening = std::collections::HashSet::new();
        for f in &self.forwards {
            f.validate()
                .map_err(|problem| ProfileError::InvalidForward {
                    forward: format!("{} {}", f.kind().label(), f.spec()),
                    problem,
                })?;
            let (addr, port) = f.listen();
            // Local and dynamic forwards share this computer's ports; remote
            // ones the server's. Port 0 (server's choice) never clashes.
            let side = f.kind() == crate::forward::ForwardKind::Remote;
            if port != 0 && !listening.insert((side, addr.to_ascii_lowercase(), port)) {
                return Err(ProfileError::DuplicateForward(format!("{addr}:{port}")));
            }
        }
        Ok(())
    }

    /// The remote command that attaches to [`Profile::tmux_session`] in
    /// control mode, creating the session if needed; `None` for a normal
    /// shell. Only valid names (see [`Profile::validate`]) give a command,
    /// so nothing needs quoting.
    #[must_use]
    pub fn tmux_command(&self) -> Option<String> {
        let name = self.tmux_session.trim();
        (!name.is_empty() && self.validate().is_ok())
            .then(|| format!("tmux -CC new-session -A -s {name}"))
    }

    /// `user@host` or `user@host:port`, for display; a serial console's
    /// port (`COM3`) and `telnet://host` (`:port` when not 23) for those.
    #[must_use]
    pub fn destination(&self) -> String {
        match self.kind {
            Kind::Serial => return self.host.trim().to_owned(),
            Kind::Local if self.host.trim().is_empty() => return "local shell".to_owned(),
            Kind::Local => return format!("local: {}", self.host.trim()),
            Kind::Telnet if self.port == 23 => return format!("telnet://{}", self.host.trim()),
            Kind::Telnet => return format!("telnet://{}:{}", self.host.trim(), self.port),
            Kind::Mosh if self.port == 22 => {
                return format!("mosh://{}@{}", self.user.trim(), self.host.trim());
            }
            Kind::Mosh => {
                return format!(
                    "mosh://{}@{}:{}",
                    self.user.trim(),
                    self.host.trim(),
                    self.port
                );
            }
            Kind::Rdp | Kind::Vnc => {
                let scheme = if self.kind == Kind::Rdp { "rdp" } else { "vnc" };
                let user = self.user.trim();
                let at = if user.is_empty() || self.kind == Kind::Vnc {
                    String::new()
                } else {
                    format!("{user}@")
                };
                let host = self.host.trim();
                return if self.port == self.kind.default_port() {
                    format!("{scheme}://{at}{host}")
                } else {
                    format!("{scheme}://{at}{host}:{}", self.port)
                };
            }
            _ => {}
        }
        if self.port == 22 {
            format!("{}@{}", self.user.trim(), self.host.trim())
        } else {
            format!("{}@{}:{}", self.user.trim(), self.host.trim(), self.port)
        }
    }

    /// Connection options for this profile.
    #[must_use]
    pub fn connect_options(&self) -> ConnectOptions {
        let mut o = ConnectOptions::new(self.host.trim(), self.port, self.user.trim())
            .with_algorithms(
                AlgorithmPolicy::default()
                    .with_rsa_sha2(self.allow_rsa_sha2)
                    .with_legacy(self.legacy_algorithms),
            );
        o.keepalive_interval =
            (self.keepalive_secs > 0).then(|| Duration::from_secs(u64::from(self.keepalive_secs)));
        o
    }

    /// Parse `user@host`, `user@host:port`, `host` or `[v6addr]:port` (as
    /// typed into a quick-connect box). `default_user` is used when no user
    /// is given. The result is not validated.
    #[must_use]
    pub fn parse_destination(input: &str, default_user: &str) -> Self {
        let input = input.trim();
        let (user, rest) = match input.rsplit_once('@') {
            Some((u, r)) => (u.to_owned(), r),
            None => (default_user.to_owned(), input),
        };
        let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
            match v6.split_once(']') {
                Some((h, tail)) => (
                    h.to_owned(),
                    tail.strip_prefix(':').and_then(|p| p.parse().ok()),
                ),
                None => (rest.to_owned(), None),
            }
        } else {
            match rest.rsplit_once(':') {
                // A single colon: host:port. More colons: a bare IPv6 address.
                Some((h, p)) if !h.contains(':') => (h.to_owned(), p.parse().ok()),
                _ => (rest.to_owned(), None),
            }
        };
        let mut profile = Self::new(input, host, user);
        profile.port = port.unwrap_or(22);
        profile
    }
}

/// The saved profiles, in display order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProfileList {
    /// Format version, for future migrations.
    #[serde(default = "current_version")]
    pub version: u32,
    /// The profiles.
    #[serde(default, rename = "profile")]
    pub profiles: Vec<Profile>,
}

fn current_version() -> u32 {
    1
}

impl ProfileList {
    /// An empty list.
    #[must_use]
    pub fn new() -> Self {
        Self {
            version: current_version(),
            profiles: Vec::new(),
        }
    }

    /// The profile with this id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    /// Replace the profile with the same id, or append it.
    pub fn upsert(&mut self, profile: Profile) {
        match self.profiles.iter_mut().find(|p| p.id == profile.id) {
            Some(p) => *p = profile,
            None => self.profiles.push(profile),
        }
    }

    /// Remove the profile with this id. Returns it if it existed.
    pub fn remove(&mut self, id: &str) -> Option<Profile> {
        let i = self.profiles.iter().position(|p| p.id == id)?;
        Some(self.profiles.remove(i))
    }

    /// The jump hosts to pass through to reach `target`, in connection
    /// order, as profiles: the first is connected to directly, every next
    /// one through the one before, and `target` through the last. Empty
    /// for a direct connection.
    ///
    /// A [`JumpHost::Profile`] hop brings its own jump hosts along, before
    /// itself. [`JumpHost::Destination`] hops get default settings and the
    /// target's user if they name none.
    ///
    /// # Errors
    /// [`ProfileError::JumpNotFound`] for a missing saved session,
    /// [`ProfileError::JumpLoop`] if a host:port appears twice on the
    /// route (the target included), [`ProfileError::TooManyJumps`] beyond
    /// [`MAX_JUMPS`] and [`ProfileError::InvalidJump`] for a hop that does
    /// not validate.
    pub fn jump_chain(&self, target: &Profile) -> Result<Vec<Profile>, ProfileError> {
        let mut out = Vec::new();
        let mut path = vec![target.id.clone()];
        self.expand_jumps(target, &mut out, &mut path)?;
        if let Some(p) = out
            .iter()
            .skip(1)
            .find(|p| p.proxy.is_some() || !p.proxy_command.is_empty())
        {
            return Err(ProfileError::ProxyNotFirst(p.name.clone()));
        }
        let mut seen = std::collections::HashSet::new();
        for p in out.iter().chain(std::iter::once(target)) {
            let host = p.host.trim().to_ascii_lowercase();
            if !seen.insert((host.clone(), p.port)) {
                return Err(ProfileError::JumpLoop(crate::hostkeys::host_name(
                    &host, p.port,
                )));
            }
        }
        Ok(out)
    }

    fn expand_jumps(
        &self,
        profile: &Profile,
        out: &mut Vec<Profile>,
        path: &mut Vec<String>,
    ) -> Result<(), ProfileError> {
        for hop in &profile.jump {
            let (label, hp) = match hop {
                JumpHost::Profile(id) => {
                    let hp = self
                        .get(id)
                        .ok_or_else(|| ProfileError::JumpNotFound(id.clone()))?;
                    if path.contains(id) {
                        return Err(ProfileError::JumpLoop(hp.name.clone()));
                    }
                    path.push(id.clone());
                    self.expand_jumps(hp, out, path)?;
                    path.pop();
                    (hp.name.clone(), hp.clone())
                }
                JumpHost::Destination(d) => {
                    let mut hp = Profile::parse_destination(d, &profile.user);
                    hp.id = String::new();
                    (d.clone(), hp)
                }
            };
            let mut check = hp.clone();
            // Its own jump hosts were validated by expanding them.
            check.jump.clear();
            check.validate().map_err(|e| ProfileError::InvalidJump {
                hop: label,
                problem: Box::new(e),
            })?;
            if out.len() >= MAX_JUMPS {
                return Err(ProfileError::TooManyJumps);
            }
            out.push(hp);
        }
        Ok(())
    }

    /// Group names in first-seen order (the empty group first if used).
    #[must_use]
    pub fn groups(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        if self.profiles.iter().any(|p| p.group.is_empty()) {
            out.push("");
        }
        for p in &self.profiles {
            if !p.group.is_empty() && !out.contains(&p.group.as_str()) {
                out.push(&p.group);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_round_trip_and_are_checked() {
        let mut p = Profile::new("web", "web.example", "me");
        assert!(!toml::to_string(&p).unwrap().contains("tags"));
        p.tags = vec!["production".into(), "équipe-1".into()];
        assert_eq!(p.validate(), Ok(()));
        let back: Profile = toml::from_str(&toml::to_string(&p).unwrap()).unwrap();
        assert_eq!(back.tags, p.tags);
        p.tags.push("two words".into());
        assert_eq!(
            p.validate(),
            Err(ProfileError::InvalidTag("two words".into()))
        );
        p.tags = vec![String::new()];
        assert!(p.validate().is_err());
        p.tags = (0..=MAX_TAGS).map(|i| format!("t{i}")).collect();
        assert_eq!(p.validate(), Err(ProfileError::TooManyTags));
        assert!(!valid_tag(&"x".repeat(MAX_TAG_LEN + 1)));
        assert!(valid_tag(&"é".repeat(MAX_TAG_LEN)));
    }

    #[test]
    fn serial_and_telnet_profiles() {
        let s = Profile::serial(
            "switch",
            "/dev/ttyUSB0",
            crate::serial::LineSettings::parse("115200").unwrap(),
        );
        assert_eq!(s.validate(), Ok(()));
        let text = toml::to_string(&s).unwrap();
        assert!(text.contains("kind = \"serial\""), "{text}");
        assert!(text.contains("serial = \"115200,8N1,none\""), "{text}");
        let back: Profile = toml::from_str(&text).unwrap();
        assert_eq!(back.serial.speed, 115_200);
        assert_eq!(back.kind, Kind::Serial);
        let mut bad = s.clone();
        bad.host = "/etc/passwd".into();
        assert_eq!(bad.validate(), Err(ProfileError::InvalidSerialPort));

        let t = Profile::telnet("router", "10.0.0.1", 23);
        assert_eq!(t.validate(), Ok(()), "no user needed");
        assert!(!t.kind.is_ssh());
        let back: Profile = toml::from_str(&toml::to_string(&t).unwrap()).unwrap();
        assert_eq!((back.kind, back.port), (Kind::Telnet, 23));
        assert_eq!(s.destination(), "/dev/ttyUSB0");
        assert_eq!(t.destination(), "telnet://10.0.0.1");
        // An SSH profile does not write the serial line.
        assert!(
            !toml::to_string(&Profile::new("a", "h", "u"))
                .unwrap()
                .contains("serial")
        );
    }

    #[test]
    fn mosh_profiles() {
        let mut m = Profile::mosh("laptop", "box.example.org", "jurgen");
        assert_eq!(m.validate(), Ok(()));
        assert!(!m.kind.is_ssh());
        assert!(m.kind.logs_in_with_ssh());
        assert_eq!(m.destination(), "mosh://jurgen@box.example.org");
        assert_eq!(m.mosh_server_program(), "mosh-server");
        let text = toml::to_string(&m).unwrap();
        assert!(text.contains("kind = \"mosh\""), "{text}");
        assert!(!text.contains("mosh_server"));
        m.mosh_server = "/opt/mosh/bin/mosh-server".into();
        m.port = 2222;
        let back: Profile = toml::from_str(&toml::to_string(&m).unwrap()).unwrap();
        assert_eq!(back.kind, Kind::Mosh);
        assert_eq!(back.mosh_server_program(), "/opt/mosh/bin/mosh-server");
        assert_eq!(back.destination(), "mosh://jurgen@box.example.org:2222");
        m.mosh_server = "a\nb".into();
        assert_eq!(m.validate(), Err(ProfileError::InvalidMoshServer));
        m.mosh_server.clear();
        m.user.clear();
        assert_eq!(
            m.validate(),
            Err(ProfileError::EmptyUser),
            "SSH rules apply"
        );
    }

    #[test]
    fn desktop_profiles() {
        let mut r = Profile::desktop("win", Kind::Rdp, "win.example.org", "jurgen");
        assert_eq!(r.port, 3389);
        assert_eq!(r.validate(), Ok(()));
        assert!(r.kind.is_desktop() && !r.kind.is_ssh() && !r.kind.logs_in_with_ssh());
        assert_eq!(r.destination(), "rdp://jurgen@win.example.org");
        r.user.clear();
        assert_eq!(r.validate(), Ok(()), "the user is asked for");
        r.port = 3390;
        assert_eq!(r.destination(), "rdp://win.example.org:3390");
        let text = toml::to_string(&r).unwrap();
        assert!(text.contains("kind = \"rdp\""), "{text}");
        let back: Profile = toml::from_str(&text).unwrap();
        assert_eq!(back.kind, Kind::Rdp);
        r.jump = vec![JumpHost::Destination("ops@bastion".into())];
        assert_eq!(r.validate(), Ok(()));
        r.jump = vec![JumpHost::Destination("bastion".into())];
        assert!(
            matches!(r.validate(), Err(ProfileError::InvalidJump { .. })),
            "a jump host needs its own SSH user"
        );
        let mut v = Profile::desktop("pi", Kind::Vnc, "pi.local", "ignored");
        assert_eq!(v.destination(), "vnc://pi.local");
        v.port = 5901;
        assert_eq!(v.destination(), "vnc://pi.local:5901");
        v.host = "-oProxy".into();
        assert_eq!(v.validate(), Err(ProfileError::InvalidHost));
        assert_eq!(Kind::Telnet.default_port(), 23);
    }

    #[test]
    fn kind_is_saved_only_when_not_a_terminal() {
        let mut p = Profile::new("files", "files.example.org", "up");
        assert!(!toml::to_string(&p).unwrap().contains("kind"));
        p.kind = Kind::Sftp;
        let text = toml::to_string(&p).unwrap();
        assert!(text.contains("kind = \"sftp\""), "{text}");
        assert_eq!(toml::from_str::<Profile>(&text).unwrap(), p);
        let mut l = Profile::new("here", "", "");
        l.kind = Kind::Local;
        assert_eq!(l.validate(), Ok(()));
        assert_eq!(l.destination(), "local shell");
        l.host = "htop -d 5".into();
        assert_eq!(
            (l.validate(), l.destination().as_str()),
            (Ok(()), "local: htop -d 5")
        );
        l.host = "a\nb".into();
        assert!(l.validate().is_err());
        assert!(!Kind::Local.is_ssh() && !Kind::Local.logs_in_with_ssh());
        p.kind = Kind::Tunnels;
        let t = toml::to_string(&p).unwrap();
        assert!(t.contains("kind = \"tunnels\""), "{t}");
        assert!(Kind::Tunnels.is_ssh() && Kind::Tunnels.logs_in_with_ssh());
        assert_eq!(Kind::Tunnels.default_port(), 22);
        // A file from before the field: a terminal.
        let old = text.replace("kind = \"sftp\"\n", "");
        assert_eq!(
            toml::from_str::<Profile>(&old).unwrap().kind,
            Kind::Terminal
        );
    }

    #[test]
    fn proxy_is_saved_as_its_url_and_checked() {
        let mut p = Profile::new("web", "web.example.org", "jurgen");
        p.proxy = crate::proxy::ProxyServer::parse("socks5://me@proxy:1080");
        let text = toml::to_string(&p).unwrap();
        assert!(
            text.contains("proxy = \"socks5://me@proxy:1080\""),
            "{text}"
        );
        let back: Profile = toml::from_str(&text).unwrap();
        assert_eq!(back, p);
        assert!(
            !toml::to_string(&Profile::new("a", "b", "c"))
                .unwrap()
                .contains("proxy")
        );
        // A password in the URL is refused when read.
        let bad = text.replace("me@", "me:secret@");
        assert!(toml::from_str::<Profile>(&bad).is_err());
        assert_eq!(p.validate(), Ok(()));

        // A proxy or jump hosts, not both.
        let mut both = p.clone();
        both.jump = vec![JumpHost::Destination("bastion".into())];
        assert_eq!(both.validate(), Err(ProfileError::ProxyAndJump));

        // Only the first jump host is reached through a proxy.
        let mut list = ProfileList::new();
        let mut first = Profile::new("first", "first.lan", "u");
        first.proxy = p.proxy.clone();
        let mut second = Profile::new("second", "second.lan", "u");
        second.proxy = p.proxy.clone();
        second.jump = Vec::new();
        list.upsert(first.clone());
        list.upsert(second.clone());
        let mut target = Profile::new("t", "t.lan", "u");
        target.jump = vec![JumpHost::Profile(first.id.clone())];
        assert_eq!(list.jump_chain(&target).unwrap().len(), 1);
        target.jump.push(JumpHost::Profile(second.id.clone()));
        assert_eq!(
            list.jump_chain(&target),
            Err(ProfileError::ProxyNotFirst("second".into()))
        );
    }

    #[test]
    fn toml_round_trip_and_defaults() {
        let mut list = ProfileList::new();
        let mut p = Profile::new("web", "web.example.org", "jurgen");
        p.auth = AuthPreference::KeyFile {
            path: "~/.ssh/id_ed25519".into(),
        };
        p.group = "prod".into();
        list.upsert(p.clone());
        let text = toml::to_string(&list).unwrap();
        assert!(text.contains("method = \"key-file\""), "{text}");
        assert!(!text.contains("allow_rsa_sha2"), "{text}");
        let back: ProfileList = toml::from_str(&text).unwrap();
        assert_eq!(back, list);

        // Minimal hand-written entry; unknown fields are ignored.
        let minimal: ProfileList = toml::from_str(
            "[[profile]]\nid = \"x\"\nname = \"n\"\nhost = \"h\"\nuser = \"u\"\nfuture = 1\n",
        )
        .unwrap();
        let m = &minimal.profiles[0];
        assert_eq!((m.port, m.keepalive_secs), (22, 30));
        assert_eq!(m.auth, AuthPreference::Agent);
        assert!(!m.allow_rsa_sha2);
        assert!(m.auto_reconnect);
        assert!(!m.log_session);
        let mut logged = m.clone();
        logged.log_session = true;
        let text = toml::to_string(&logged).unwrap();
        assert!(text.contains("log_session = true"), "{text}");
        assert!(!toml::to_string(m).unwrap().contains("log_session"));
        assert_eq!(minimal.version, 1);
        let mut off = m.clone();
        off.auto_reconnect = false;
        let text = toml::to_string(&off).unwrap();
        assert!(text.contains("auto_reconnect = false"), "{text}");
        assert!(!toml::to_string(m).unwrap().contains("auto_reconnect"));
        assert!(m.password_command.is_empty());
        assert!(!toml::to_string(m).unwrap().contains("password_command"));
        let mut cmd = m.clone();
        cmd.password_command = "bw get password %n".into();
        let back: ProfileList = toml::from_str(
            &toml::to_string(&ProfileList {
                version: 1,
                profiles: vec![cmd.clone()],
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(back.profiles[0].password_command, "bw get password %n");
        cmd.password_command = "bw get\npassword".into();
        assert_eq!(cmd.validate(), Err(ProfileError::InvalidPasswordCommand));
    }

    #[test]
    fn forwards_are_validated() {
        use crate::forward::ForwardKind::{Dynamic, Local, Remote};
        let mut p = Profile::new("web", "web.example.org", "jurgen");
        p.forwards = vec![
            Forward::parse(Local, "8080:db:5432").unwrap(),
            Forward::parse(Dynamic, "1080").unwrap(),
            // The same port on the server side does not clash with a local one.
            Forward::parse(Remote, "8080:127.0.0.1:80").unwrap(),
            Forward::parse(Remote, "0:127.0.0.1:81").unwrap(),
            Forward::parse(Remote, "0:127.0.0.1:82").unwrap(),
        ];
        assert_eq!(p.validate(), Ok(()));
        let text = toml::to_string(&p).unwrap();
        let back: Profile = toml::from_str(&text).unwrap();
        assert_eq!(back.forwards, p.forwards);

        p.forwards.push(Forward::parse(Dynamic, "8080").unwrap());
        assert_eq!(
            p.validate(),
            Err(ProfileError::DuplicateForward("127.0.0.1:8080".into()))
        );
        p.forwards.pop();
        // Hand-edited files are checked too.
        p.forwards.push(Forward::Local {
            bind_address: "*".into(),
            bind_port: 0,
            host: "db".into(),
            port: 1,
        });
        assert_eq!(
            p.validate().unwrap_err().to_string(),
            "port forward local *:0:db:1: the port must be between 1 and 65535"
        );
        p.forwards = vec![Forward::parse(Dynamic, "1080").unwrap(); MAX_FORWARDS + 1];
        assert_eq!(p.validate(), Err(ProfileError::TooManyForwards));
    }

    #[test]
    fn ids_are_unique_hex() {
        let (a, b) = (Profile::new_id(), Profile::new_id());
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn validation() {
        let ok = Profile::new("n", "host", "user");
        assert_eq!(ok.validate(), Ok(()));
        let with = |f: fn(&mut Profile)| {
            let mut p = ok.clone();
            f(&mut p);
            p.validate()
        };
        assert_eq!(with(|p| p.host = " ".into()), Err(ProfileError::EmptyHost));
        assert_eq!(
            with(|p| p.host = "-oProxyCommand=x".into()),
            Err(ProfileError::InvalidHost)
        );
        assert_eq!(
            with(|p| p.host = "a b".into()),
            Err(ProfileError::InvalidHost)
        );
        assert_eq!(
            with(|p| p.user = String::new()),
            Err(ProfileError::EmptyUser)
        );
        assert_eq!(
            with(|p| p.user = "a\nb".into()),
            Err(ProfileError::InvalidUser)
        );
        assert_eq!(with(|p| p.port = 0), Err(ProfileError::InvalidPort));
        assert_eq!(
            with(|p| p.auth = AuthPreference::KeyFile { path: " ".into() }),
            Err(ProfileError::EmptyKeyPath)
        );
    }

    #[test]
    fn connect_options_follow_the_profile() {
        let mut p = Profile::new("n", " h ", "u");
        p.port = 2222;
        p.keepalive_secs = 0;
        assert_eq!(p.tmux_command(), None);
        p.tmux_session = "work_1".into();
        assert_eq!(
            p.tmux_command().as_deref(),
            Some("tmux -CC new-session -A -s work_1")
        );
        p.tmux_session = "x; rm -rf ~".into();
        assert_eq!(p.validate(), Err(ProfileError::InvalidTmuxSession));
        assert_eq!(p.tmux_command(), None);
        p.tmux_session.clear();
        let o = p.connect_options();
        assert_eq!((o.host.as_str(), o.port, o.user.as_str()), ("h", 2222, "u"));
        assert_eq!(o.keepalive_interval, None);
        assert_eq!(p.destination(), "u@h:2222");
    }

    #[test]
    fn parse_destination() {
        let p = Profile::parse_destination("root@db1:2200", "me");
        assert_eq!(
            (p.user.as_str(), p.host.as_str(), p.port),
            ("root", "db1", 2200)
        );
        let p = Profile::parse_destination("db1", "me");
        assert_eq!(
            (p.user.as_str(), p.host.as_str(), p.port),
            ("me", "db1", 22)
        );
        let p = Profile::parse_destination("a@[::1]:2022", "me");
        assert_eq!((p.host.as_str(), p.port), ("::1", 2022));
        let p = Profile::parse_destination("fe80::1", "me");
        assert_eq!((p.host.as_str(), p.port), ("fe80::1", 22));
        // The last @ separates the user (user names may contain @).
        let p = Profile::parse_destination("a@corp@h", "me");
        assert_eq!((p.user.as_str(), p.host.as_str()), ("a@corp", "h"));
    }

    #[test]
    fn jump_chains() {
        let mut list = ProfileList::new();
        let mut outer = Profile::new("outer", "bastion.example", "ops");
        outer.port = 2222;
        let mut inner = Profile::new("inner", "10.0.0.5", "admin");
        inner.jump = vec![JumpHost::Profile(outer.id.clone())];
        let mut target = Profile::new("db", "db.internal", "me");
        target.jump = vec![
            JumpHost::Profile(inner.id.clone()),
            JumpHost::Destination("gw.internal:2200".into()),
        ];
        list.upsert(outer.clone());
        list.upsert(inner.clone());
        list.upsert(target.clone());

        let chain = list.jump_chain(&target).unwrap();
        let names: Vec<String> = chain.iter().map(Profile::destination).collect();
        assert_eq!(
            names,
            [
                "ops@bastion.example:2222",
                "admin@10.0.0.5",
                "me@gw.internal:2200"
            ]
        );
        assert!(list.jump_chain(&outer).unwrap().is_empty());

        // TOML round trip keeps the hops.
        let text = toml::to_string(&list).unwrap();
        let back: ProfileList = toml::from_str(&text).unwrap();
        assert_eq!(back, list);

        // A profile that jumps through itself, directly or via another.
        let mut a = outer.clone();
        a.jump = vec![JumpHost::Profile(target.id.clone())];
        list.upsert(a);
        assert!(matches!(
            list.jump_chain(&target),
            Err(ProfileError::JumpLoop(_))
        ));
        list.upsert(outer.clone());

        // The same host twice on the route.
        let mut t = target.clone();
        t.jump
            .push(JumpHost::Destination("ops@BASTION.example:2222".into()));
        assert!(
            matches!(list.jump_chain(&t), Err(ProfileError::JumpLoop(h)) if h == "[bastion.example]:2222")
        );
        let mut t = target.clone();
        t.jump = vec![JumpHost::Destination("db.internal".into())];
        assert!(matches!(
            list.jump_chain(&t),
            Err(ProfileError::JumpLoop(_))
        ));

        // Missing, invalid, too many.
        let mut t = target.clone();
        t.jump = vec![JumpHost::Profile("gone".into())];
        assert_eq!(
            list.jump_chain(&t),
            Err(ProfileError::JumpNotFound("gone".into()))
        );
        t.jump = vec![JumpHost::Destination("-oProxyCommand=x".into())];
        assert!(matches!(
            t.validate(),
            Err(ProfileError::InvalidJump { problem, .. }) if *problem == ProfileError::InvalidHost
        ));
        t.jump = (0..=MAX_JUMPS)
            .map(|i| JumpHost::Destination(format!("h{i}")))
            .collect();
        assert_eq!(t.validate(), Err(ProfileError::TooManyJumps));
        assert_eq!(list.jump_chain(&t), Err(ProfileError::TooManyJumps));
        t.jump.pop();
        assert_eq!(list.jump_chain(&t).unwrap().len(), MAX_JUMPS);
    }

    #[test]
    fn list_operations() {
        let mut l = ProfileList::new();
        let mut a = Profile::new("a", "h", "u");
        let b = Profile::new("b", "h", "u");
        a.group = "g".into();
        l.upsert(a.clone());
        l.upsert(b.clone());
        assert_eq!(l.groups(), vec!["", "g"]);
        a.name = "a2".into();
        l.upsert(a.clone());
        assert_eq!(l.profiles.len(), 2);
        assert_eq!(l.get(&a.id).unwrap().name, "a2");
        assert_eq!(l.remove(&b.id).unwrap().name, "b");
        assert!(l.remove(&b.id).is_none());
    }
}
