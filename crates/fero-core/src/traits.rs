// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Abstractions the application implements for the core.
//!
//! `fero-core` never opens sockets, touches the filesystem or spawns
//! processes by itself. Everything that reaches outside the process goes
//! through one of these traits, so that FeroSSH can map them to AppContainer
//! capabilities and FeroShell to the usual per-OS locations.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;

use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

/// A boxed, `Send` future, used where traits need to return futures.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A bidirectional byte stream (a TCP connection, a named pipe, a Unix socket…).
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + ?Sized> AsyncStream for T {}

/// A boxed [`AsyncStream`].
pub type BoxedStream = Box<dyn AsyncStream>;

/// Opens the transport to an SSH server.
///
/// This is the only way the core reaches the network. Implementations decide
/// how names are resolved and which connections are allowed (proxies, jump
/// hosts and AppContainer network capabilities all live behind this trait).
pub trait Connector: Send + Sync {
    /// Connect to `host` on `port`.
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<BoxedStream>>;
}

/// Opens a connection to an SSH agent.
///
/// On Unix this is usually the socket in `SSH_AUTH_SOCK`; on Windows the
/// OpenSSH named pipe or Pageant. Implementations live in the application.
pub trait AgentConnector: Send + Sync {
    /// Open a new connection to the agent.
    fn connect(&self) -> BoxFuture<'_, io::Result<BoxedStream>>;
}

/// Identifies a piece of persistent data the core needs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StorageKey {
    /// The `known_hosts` database, in OpenSSH format.
    KnownHosts,
    /// The saved session profiles ([`ProfileList`](crate::config::ProfileList)),
    /// in whatever serde format the application chooses.
    Profiles,
}

/// Persistent storage for the core.
///
/// The application decides where each [`StorageKey`] lives (for example
/// `~/.ssh/known_hosts`, `%APPDATA%` or AppContainer storage). Calls are
/// synchronous and should be quick; the data involved is small.
pub trait Storage: Send + Sync {
    /// Read the whole item. Returns `Ok(None)` if it does not exist yet.
    fn read(&self, key: &StorageKey) -> io::Result<Option<Vec<u8>>>;

    /// Replace the whole item. Implementations should write atomically
    /// (for example write a temporary file and rename it).
    fn write(&self, key: &StorageKey, data: &[u8]) -> io::Result<()>;
}

/// In-memory [`Storage`], for tests and ephemeral sessions.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    items: Mutex<HashMap<StorageKey, Vec<u8>>>,
}

impl MemoryStorage {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Storage for MemoryStorage {
    fn read(&self, key: &StorageKey) -> io::Result<Option<Vec<u8>>> {
        let items = self
            .items
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;
        Ok(items.get(key).cloned())
    }

    fn write(&self, key: &StorageKey, data: &[u8]) -> io::Result<()> {
        let mut items = self
            .items
            .lock()
            .map_err(|_| io::Error::other("storage lock poisoned"))?;
        items.insert(key.clone(), data.to_vec());
        Ok(())
    }
}

/// Identifies a secret the application may remember for the user.
///
/// Passwords are never stored (see the security requirements): only key
/// passphrases, when the user asks for it, and random keys the
/// application makes to encrypt its own files.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecretId {
    /// The passphrase of an encrypted private key, identified by the SHA-256
    /// fingerprint of its public key (`SHA256:…`), so it follows the key and
    /// not the file name.
    KeyPassphrase {
        /// SHA-256 fingerprint of the key.
        fingerprint: String,
    },
    /// A random key the application encrypts its command history with,
    /// so the history files read only where this secret is kept.
    HistoryKey,
}

impl SecretId {
    /// A stable, printable name for this secret, usable as the account name
    /// in an OS keychain.
    #[must_use]
    pub fn account(&self) -> String {
        match self {
            SecretId::KeyPassphrase { fingerprint } => format!("key-passphrase:{fingerprint}"),
            SecretId::HistoryKey => "command-history-key".to_owned(),
        }
    }
}

/// A secret store, normally the OS keychain (Windows Credential Manager,
/// macOS Keychain, Secret Service on Linux).
///
/// Calls may block briefly (a D-Bus round trip, a keychain unlock dialog);
/// call them off the UI thread.
pub trait Secrets: Send + Sync {
    /// Read a secret. `Ok(None)` if nothing is stored.
    fn get(&self, id: &SecretId) -> io::Result<Option<Zeroizing<String>>>;

    /// Store or replace a secret.
    fn set(&self, id: &SecretId, secret: &str) -> io::Result<()>;

    /// Delete a secret. Deleting a missing secret is not an error.
    fn delete(&self, id: &SecretId) -> io::Result<()>;
}

/// A [`Secrets`] store that keeps nothing: every lookup misses and every
/// write is refused. Use it where remembering secrets is turned off.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSecrets;

impl Secrets for NoSecrets {
    fn get(&self, _id: &SecretId) -> io::Result<Option<Zeroizing<String>>> {
        Ok(None)
    }

    fn set(&self, _id: &SecretId, _secret: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no secret store is available",
        ))
    }

    fn delete(&self, _id: &SecretId) -> io::Result<()> {
        Ok(())
    }
}

/// An in-memory [`Secrets`] store, for tests.
#[derive(Debug, Default)]
pub struct MemorySecrets {
    items: Mutex<HashMap<SecretId, Zeroizing<String>>>,
}

impl MemorySecrets {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Secrets for MemorySecrets {
    fn get(&self, id: &SecretId) -> io::Result<Option<Zeroizing<String>>> {
        let items = self
            .items
            .lock()
            .map_err(|_| io::Error::other("poisoned lock"))?;
        Ok(items.get(id).cloned())
    }

    fn set(&self, id: &SecretId, secret: &str) -> io::Result<()> {
        self.items
            .lock()
            .map_err(|_| io::Error::other("poisoned lock"))?
            .insert(id.clone(), Zeroizing::new(secret.to_owned()));
        Ok(())
    }

    fn delete(&self, id: &SecretId) -> io::Result<()> {
        self.items
            .lock()
            .map_err(|_| io::Error::other("poisoned lock"))?
            .remove(id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_storage_round_trip() {
        let s = MemoryStorage::new();
        assert_eq!(s.read(&StorageKey::KnownHosts).unwrap(), None);
        s.write(&StorageKey::KnownHosts, b"abc").unwrap();
        assert_eq!(
            s.read(&StorageKey::KnownHosts).unwrap().as_deref(),
            Some(&b"abc"[..])
        );
    }

    #[test]
    fn secret_stores() {
        let id = SecretId::KeyPassphrase {
            fingerprint: "SHA256:abc".into(),
        };
        assert_eq!(id.account(), "key-passphrase:SHA256:abc");
        let m = MemorySecrets::new();
        assert_eq!(m.get(&id).unwrap(), None);
        m.set(&id, "pw").unwrap();
        assert_eq!(m.get(&id).unwrap().unwrap().as_str(), "pw");
        m.delete(&id).unwrap();
        m.delete(&id).unwrap();
        assert_eq!(m.get(&id).unwrap(), None);
        assert!(NoSecrets.set(&id, "pw").is_err());
        assert_eq!(NoSecrets.get(&id).unwrap(), None);
    }
}
