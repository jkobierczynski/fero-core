// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! `fero-core`: the shared SSH core library for FeroShell and FeroSSH.
//!
//! Planned modules (phase 1 onwards): `ssh`, `sftp`, `term`, `tmux`,
//! `hostkeys`, `config` and `traits`.
//!
//! This crate must stay usable inside a Windows AppContainer: no UI
//! dependencies, no hard-coded filesystem paths, no process spawning, and
//! networking, storage, secrets and agent access only through caller-provided
//! traits. See the README for the full list of requirements.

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
