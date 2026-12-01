// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! `fero-core`: the shared SSH core library for FeroShell and FeroSSH.
//!
//! - [`config`]: saved session profiles (serde model)
//! - [`ssh`]: connections, host key verification, authentication, channels
//! - [`hostkeys`]: `known_hosts` parsing and strict verification
//! - [`sftp`]: file browsing and transfers with progress and resume
//! - [`forward`]: port forward model, SOCKS handshake, stream copying
//! - [`ssh_config`]: OpenSSH `ssh_config` hosts as profiles (ported from FeroSSH)
//! - [`term`]: VT parsing and screen grid (`alacritty_terminal`)
//! - [`tmux`]: tmux control mode (`tmux -CC`) protocol and session tracking
//! - [`traits`]: storage, secrets, network connector and agent abstractions
//! - [`sanitize`]: cleaning untrusted strings from the server
//!
//! This crate must stay usable inside a Windows AppContainer: no UI
//! dependencies, no hard-coded filesystem paths, no process spawning, and
//! networking, storage and agent access only through caller-provided
//! traits. See the README for the full list of requirements.

pub mod config;
pub mod error;
pub mod forward;
pub mod hostkeys;
pub mod proxy;
pub mod sanitize;
pub mod serial;
pub mod sftp;
pub mod ssh;
pub mod ssh_config;
pub mod sshfp;
pub mod term;
pub mod tmux;
pub mod traits;

pub use error::{Error, Result, SftpErrorKind};

/// Version of `fero-core`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_set() {
        assert!(!VERSION.is_empty());
    }
}
