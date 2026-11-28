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
}
