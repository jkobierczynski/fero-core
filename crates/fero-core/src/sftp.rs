// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! SFTP over an authenticated [`Session`](crate::ssh::Session), using
//! `russh-sftp`.
//!
//! Remote paths are POSIX-style strings (`/home/user/file`), as the SFTP
//! protocol defines them. The core never touches local files: transfers read
//! from and write to any `AsyncRead`/`AsyncWrite` the application provides,
//! so FeroSSH can hand in AppContainer-brokered files.
//!
//! File names sent by the server are untrusted. [`DirEntry::display_name`] is
//! sanitised for display, and [`crate::sanitize::local_file_name`] must be
//! used before a remote name becomes part of a local path.

use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Error, Result, SftpErrorKind};
use crate::sanitize;

/// Size of one read or write request.
pub const CHUNK_SIZE: usize = 32 * 1024;

/// Kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link (not followed).
    Symlink,
    /// Anything else (device, socket, FIFO).
    Other,
}

/// One file or directory on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirEntry {
    /// The name exactly as the server sent it. Use it only to build remote
    /// paths (with [`join`]).
    pub name: String,
    /// The name sanitised for display.
    pub display_name: String,
    /// Kind.
    pub kind: EntryKind,
    /// Size in bytes, if the server reported it.
    pub size: Option<u64>,
    /// Last modification, seconds since the Unix epoch.
    pub modified: Option<u64>,
    /// Unix permission bits (including the file type bits), if reported.
    pub permissions: Option<u32>,
}

impl DirEntry {
    fn new(name: String, attrs: &FileAttributes) -> Self {
        let kind = match attrs.file_type() {
            FileType::Dir => EntryKind::Dir,
            FileType::File => EntryKind::File,
            FileType::Symlink => EntryKind::Symlink,
            FileType::Other => EntryKind::Other,
        };
        Self {
            display_name: sanitize::single_line(&name),
            name,
            kind,
            size: attrs.size,
            modified: attrs.mtime.map(u64::from),
            permissions: attrs.permissions,
        }
    }

    /// `true` for directories.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }
}

/// Join a remote directory and a name (POSIX rules; an absolute `name`
/// replaces the directory).
#[must_use]
pub fn join(dir: &str, name: &str) -> String {
    if name.starts_with('/') || dir.is_empty() {
        name.to_owned()
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// The parent of a remote path (`/` stays `/`).
#[must_use]
pub fn parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None if path.starts_with('/') => "/".to_owned(),
        Some(i) => trimmed[..i].to_owned(),
        None => ".".to_owned(),
    }
}

fn map_err(e: SftpError) -> Error {
    match e {
        SftpError::Status(s) => {
            let kind = match s.status_code {
                StatusCode::NoSuchFile => SftpErrorKind::NotFound,
                StatusCode::PermissionDenied => SftpErrorKind::PermissionDenied,
                StatusCode::OpUnsupported => SftpErrorKind::Unsupported,
                StatusCode::NoConnection | StatusCode::ConnectionLost => {
                    SftpErrorKind::ConnectionLost
                }
                _ => SftpErrorKind::Failure,
            };
            let message = if s.error_message.is_empty() {
                s.status_code.to_string()
            } else {
                sanitize::single_line(&s.error_message)
            };
            Error::Sftp { kind, message }
        }
        SftpError::Timeout => Error::Sftp {
            kind: SftpErrorKind::ConnectionLost,
            message: "the server did not answer in time".into(),
        },
        other => Error::Sftp {
            kind: SftpErrorKind::Failure,
            message: sanitize::single_line(&other.to_string()),
        },
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::Io(e)
}

/// An open SFTP session. Cheap operations are methods; transfers stream in
/// [`CHUNK_SIZE`] pieces and report progress.
pub struct Sftp {
    inner: SftpSession,
}

impl std::fmt::Debug for Sftp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sftp").finish_non_exhaustive()
    }
}

impl Sftp {
    /// Start SFTP over an already opened `sftp` subsystem stream.
    pub(crate) async fn start<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let inner = SftpSession::new(stream).await.map_err(map_err)?;
        Ok(Self { inner })
    }

    /// The absolute form of `path` (`"."` gives the home directory).
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        self.inner.canonicalize(path).await.map_err(map_err)
    }

    /// The entries of a directory, without `.` and `..`: directories first,
    /// then by name.
    ///
    /// # Errors
    /// SFTP errors (for example [`SftpErrorKind::NotFound`]).
    pub async fn list(&self, dir: &str) -> Result<Vec<DirEntry>> {
        let rd = self.inner.read_dir(dir).await.map_err(map_err)?;
        let mut out: Vec<DirEntry> = rd
            .filter(|e| {
                let n = e.file_name();
                n != "." && n != ".."
            })
            .map(|e| DirEntry::new(e.file_name(), &e.metadata()))
            .collect();
        out.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(out)
    }

    /// Information about one path (symbolic links are followed).
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn stat(&self, path: &str) -> Result<DirEntry> {
        let attrs = self.inner.metadata(path).await.map_err(map_err)?;
        let name = path.rsplit('/').next().unwrap_or(path).to_owned();
        Ok(DirEntry::new(name, &attrs))
    }

    /// Create a directory.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn mkdir(&self, path: &str) -> Result<()> {
        self.inner.create_dir(path).await.map_err(map_err)
    }

    /// Remove a file.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn remove_file(&self, path: &str) -> Result<()> {
        self.inner.remove_file(path).await.map_err(map_err)
    }

    /// Remove an empty directory.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn remove_dir(&self, path: &str) -> Result<()> {
        self.inner.remove_dir(path).await.map_err(map_err)
    }

    /// Rename or move.
    ///
    /// # Errors
    /// SFTP errors (some servers refuse to overwrite an existing target).
    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.inner.rename(from, to).await.map_err(map_err)
    }

    /// Set the permission bits of `path` (`mode & 0o7777`; the file type
    /// bits are not sent). Symbolic links are followed, as with `chmod`.
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn set_permissions(&self, path: &str, mode: u32) -> Result<()> {
        let attrs = FileAttributes {
            permissions: Some(mode & 0o7777),
            ..FileAttributes::empty()
        };
        self.inner.set_metadata(path, attrs).await.map_err(map_err)
    }

    /// Copy the remote file at `path`, starting at byte `offset`, into
    /// `local`. To resume a download, open the local file for appending and
    /// pass its current length as `offset`.
    ///
    /// `progress` is called after every chunk with the number of bytes
    /// transferred so far (counting from 0, not from `offset`); return
    /// `false` to cancel. Returns the bytes copied.
    ///
    /// # Errors
    /// SFTP or local I/O errors, or [`Error::Cancelled`].
    pub async fn download<W>(
        &self,
        path: &str,
        offset: u64,
        local: &mut W,
        progress: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Result<u64>
    where
        W: AsyncWrite + Unpin + Send + ?Sized,
    {
        let mut file = self.inner.open(path).await.map_err(map_err)?;
        if offset > 0 {
            file.seek(std::io::SeekFrom::Start(offset))
                .await
                .map_err(io_err)?;
        }
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut done = 0u64;
        loop {
            let n = file.read(&mut buf).await.map_err(io_err)?;
            if n == 0 {
                break;
            }
            local.write_all(&buf[..n]).await.map_err(io_err)?;
            done += n as u64;
            if !progress(done) {
                let _ = file.shutdown().await;
                return Err(Error::Cancelled);
            }
        }
        local.flush().await.map_err(io_err)?;
        let _ = file.shutdown().await;
        Ok(done)
    }

    /// Copy `local` to the remote file at `path`, writing from byte `offset`.
    /// With `offset == 0` the remote file is created or truncated. To resume
    /// an upload, pass the remote file's current size as `offset` and a
    /// reader positioned at that offset.
    ///
    /// `progress` works as in [`download`](Self::download). Returns the
    /// bytes copied.
    ///
    /// # Errors
    /// SFTP or local I/O errors, or [`Error::Cancelled`].
    pub async fn upload<R>(
        &self,
        local: &mut R,
        path: &str,
        offset: u64,
        progress: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin + Send + ?Sized,
    {
        let mut flags = OpenFlags::WRITE | OpenFlags::CREATE;
        if offset == 0 {
            flags |= OpenFlags::TRUNCATE;
        }
        let mut file = self
            .inner
            .open_with_flags(path, flags)
            .await
            .map_err(map_err)?;
        if offset > 0 {
            file.seek(std::io::SeekFrom::Start(offset))
                .await
                .map_err(io_err)?;
        }
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut done = 0u64;
        loop {
            let n = local.read(&mut buf).await.map_err(io_err)?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n]).await.map_err(io_err)?;
            done += n as u64;
            if !progress(done) {
                let _ = file.shutdown().await;
                return Err(Error::Cancelled);
            }
        }
        file.flush().await.map_err(io_err)?;
        file.shutdown().await.map_err(io_err)?;
        Ok(done)
    }

    /// End the SFTP session (the SSH connection stays open).
    ///
    /// # Errors
    /// SFTP errors.
    pub async fn close(&self) -> Result<()> {
        self.inner.close().await.map_err(map_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_and_parent() {
        assert_eq!(join("/home/u", "f"), "/home/u/f");
        assert_eq!(join("/", "etc"), "/etc");
        assert_eq!(join("/home/u/", "f"), "/home/u/f");
        assert_eq!(join("/home/u", "/abs"), "/abs");
        assert_eq!(join("", "f"), "f");
        assert_eq!(parent("/home/u/f"), "/home/u");
        assert_eq!(parent("/home/u/"), "/home");
        assert_eq!(parent("/home"), "/");
        assert_eq!(parent("/"), "/");
        assert_eq!(parent("rel/x"), "rel");
        assert_eq!(parent("x"), ".");
    }
}
