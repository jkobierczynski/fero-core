// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Error type for `fero-core`.

use std::io;

/// Errors returned by `fero-core`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// I/O error from the transport, the agent or storage.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// SSH protocol error.
    #[error("SSH error: {0}")]
    Ssh(#[from] russh::Error),

    /// Key could not be parsed or used.
    #[error("key error: {0}")]
    Key(#[from] russh::keys::Error),

    /// The SSH agent failed.
    #[error("SSH agent error: {0}")]
    Agent(String),

    /// The server presented a host key that differs from the recorded one.
    /// The connection was blocked.
    #[error(
        "HOST KEY FOR {host} HAS CHANGED. Presented {presented}, expected one of: {}. \
         This could be a man-in-the-middle attack. The connection was blocked.",
        expected.join(", ")
    )]
    HostKeyChanged {
        /// `host` or `[host]:port`.
        host: String,
        /// SHA-256 fingerprint of the presented key.
        presented: String,
        /// SHA-256 fingerprints of the recorded keys.
        expected: Vec<String>,
    },

    /// The server presented a key that is marked `@revoked`.
    #[error("host key {fingerprint} for {host} is revoked")]
    HostKeyRevoked {
        /// `host` or `[host]:port`.
        host: String,
        /// SHA-256 fingerprint of the presented key.
        fingerprint: String,
    },

    /// The host key was unknown and the user did not accept it.
    #[error("unknown host key for {host} ({fingerprint}) was not accepted")]
    HostKeyNotAccepted {
        /// `host` or `[host]:port`.
        host: String,
        /// SHA-256 fingerprint of the presented key.
        fingerprint: String,
    },

    /// The server presented a host certificate, which is not supported yet.
    #[error("host certificates are not supported")]
    HostCertificateUnsupported,

    /// The server presented a host certificate that is not accepted. The
    /// connection is blocked.
    #[error("the host certificate of {host} {reason}")]
    HostCertificateRejected {
        /// `host` or `[host]:port`.
        host: String,
        /// What is wrong with it, as a sentence part ("has expired").
        reason: String,
    },

    /// An algorithm that the current policy forbids was offered or required.
    #[error("algorithm not allowed by policy: {0}")]
    AlgorithmNotAllowed(String),

    /// A server refused to open a tunnel (`direct-tcpip` channel) to
    /// `destination`, for example to reach the next jump host.
    #[error("{server} could not open a connection to {destination}: {reason}")]
    TunnelRefused {
        /// The server asked to open the tunnel (`host` or `[host]:port`).
        server: String,
        /// Where the tunnel should go (`host` or `[host]:port`).
        destination: String,
        /// Why, from the server's reason code.
        reason: String,
    },

    /// A server refused to listen for a remote port forward.
    #[error(
        "{server} refused to listen on {listen} (remote forwarding may be disabled, or the port is in use)"
    )]
    ForwardRefused {
        /// The server (`host` or `[host]:port`).
        server: String,
        /// The address and port asked for.
        listen: String,
    },

    /// Connecting (TCP, banner, key exchange) took too long.
    #[error("{host} did not answer within {seconds} seconds")]
    Timeout {
        /// The host connected to.
        host: String,
        /// The limit.
        seconds: u64,
    },

    /// The user cancelled an authentication prompt.
    #[error("authentication cancelled")]
    AuthCancelled,

    /// An SFTP request failed. `message` is sanitised server text.
    #[error("SFTP: {message}")]
    Sftp {
        /// What kind of failure.
        kind: SftpErrorKind,
        /// Details.
        message: String,
    },

    /// The operation was cancelled by the caller (for example a transfer).
    #[error("cancelled")]
    Cancelled,

    /// The number of keyboard-interactive answers did not match the prompts.
    #[error("expected {expected} keyboard-interactive answers, got {got}")]
    WrongAnswerCount {
        /// Number of prompts.
        expected: usize,
        /// Number of answers given.
        got: usize,
    },
}

impl Error {
    /// The kind of the underlying I/O error, if this is one (also inside
    /// an SSH transport error), for short messages.
    #[must_use]
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Error::Io(e) | Error::Ssh(russh::Error::IO(e)) => Some(e.kind()),
            _ => None,
        }
    }

    /// Whether trying again later may work: the network, the server not
    /// answering or refusing connections, a jump host that could not
    /// reach the next hop. Host key problems, refused logins, policy and
    /// cancellations are not.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Error::Io(_) | Error::Timeout { .. } | Error::TunnelRefused { .. } => true,
            Error::Ssh(e) => matches!(
                e,
                russh::Error::IO(_)
                    | russh::Error::Disconnect
                    | russh::Error::ConnectionTimeout
                    | russh::Error::KeepaliveTimeout
                    | russh::Error::InactivityTimeout
                    | russh::Error::SendError
                    | russh::Error::RecvError
                    | russh::Error::HUP
            ),
            _ => false,
        }
    }
}

/// Kinds of SFTP failure, for messages and decisions in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpErrorKind {
    /// No such file or directory.
    NotFound,
    /// The server refused access.
    PermissionDenied,
    /// The server does not support the operation.
    Unsupported,
    /// The connection or SFTP channel was lost, or the server timed out.
    ConnectionLost,
    /// Any other failure.
    Failure,
}

/// Convenience result type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_errors() {
        assert!(Error::Io(io::Error::from(io::ErrorKind::ConnectionRefused)).is_transient());
        assert!(
            Error::Timeout {
                host: "h".into(),
                seconds: 30
            }
            .is_transient()
        );
        assert!(Error::Ssh(russh::Error::KeepaliveTimeout).is_transient());
        assert_eq!(
            Error::Ssh(russh::Error::IO(io::ErrorKind::ConnectionRefused.into())).io_kind(),
            Some(io::ErrorKind::ConnectionRefused)
        );
        assert!(
            !Error::HostKeyChanged {
                host: "h".into(),
                presented: "a".into(),
                expected: vec![],
            }
            .is_transient()
        );
        assert!(!Error::AuthCancelled.is_transient());
        assert!(!Error::AlgorithmNotAllowed("ssh-rsa".into()).is_transient());
    }
}
