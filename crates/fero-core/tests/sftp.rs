// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! SFTP against a real OpenSSH server (`internal-sftp`, see `support`).

mod support;

use fero_core::sftp::{EntryKind, Sftp, join, parent};
use fero_core::{Error, SftpErrorKind};
use support::{Sshd, SshdOptions, block_on};

/// The test directory as an SFTP path (`/C:/…` on Windows).
fn remote_dir(sshd: &Sshd) -> String {
    let p = support::cfg_path(&sshd.dir.0);
    if cfg!(windows) { format!("/{p}") } else { p }
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

async fn upload_all(sftp: &Sftp, bytes: &[u8], path: &str, offset: u64) -> u64 {
    let mut reader = &bytes[usize::try_from(offset).unwrap()..];
    sftp.upload(&mut reader, path, offset, &mut |_| true)
        .await
        .unwrap()
}

async fn download_all(sftp: &Sftp, path: &str, offset: u64) -> Vec<u8> {
    let mut out = Vec::new();
    sftp.download(path, offset, &mut out, &mut |_| true)
        .await
        .unwrap();
    out
}

#[test]
fn browse_transfer_resume_and_cancel() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let session = sshd.connect_authenticated().await;
        let sftp = session
            .open_sftp()
            .await
            .unwrap_or_else(|e| panic!("open_sftp: {e}\n{}", sshd.log()));
        let home = sftp.canonicalize(".").await.unwrap();
        assert!(home.starts_with('/'), "{home}");

        let base = join(&remote_dir(&sshd), "sftp");
        sftp.mkdir(&base).await.unwrap();
        let path = join(&base, "data.bin");
        let bytes = data(300_000);

        // Upload with progress.
        let mut calls = Vec::new();
        let mut reader = &bytes[..];
        let n = sftp
            .upload(&mut reader, &path, 0, &mut |done| {
                calls.push(done);
                true
            })
            .await
            .unwrap();
        assert_eq!(n, bytes.len() as u64);
        assert!(calls.len() >= 9, "one call per 32 KiB chunk: {calls:?}");
        assert!(calls.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(*calls.last().unwrap(), bytes.len() as u64);

        // Listing and stat.
        let list = sftp.list(&base).await.unwrap();
        assert_eq!(list.len(), 1, "{list:?}");
        assert_eq!(list[0].name, "data.bin");
        assert_eq!(list[0].kind, EntryKind::File);
        assert_eq!(list[0].size, Some(bytes.len() as u64));
        let parent_list = sftp.list(&remote_dir(&sshd)).await.unwrap();
        let first = parent_list.first().unwrap();
        assert!(first.is_dir(), "directories first: {parent_list:?}");
        assert!(parent_list.iter().all(|e| e.name != "." && e.name != ".."));
        assert_eq!(sftp.stat(&path).await.unwrap().size, Some(300_000));

        // Download, whole and resumed from the middle.
        assert_eq!(download_all(&sftp, &path, 0).await, bytes);
        assert_eq!(download_all(&sftp, &path, 123_456).await, bytes[123_456..]);

        // Resumed upload: first part, then the rest from where it stopped.
        let resumed = join(&base, "resumed.bin");
        let mut first_part = &bytes[..100_000];
        sftp.upload(&mut first_part, &resumed, 0, &mut |_| true)
            .await
            .unwrap();
        let have = sftp.stat(&resumed).await.unwrap().size.unwrap();
        assert_eq!(have, 100_000);
        assert_eq!(upload_all(&sftp, &bytes, &resumed, have).await, 200_000);
        assert_eq!(download_all(&sftp, &resumed, 0).await, bytes);

        // A fresh upload (offset 0) truncates.
        upload_all(&sftp, b"short", &resumed, 0).await;
        assert_eq!(download_all(&sftp, &resumed, 0).await, b"short");

        // Cancel after the first chunk.
        let mut out = Vec::new();
        let r = sftp.download(&path, 0, &mut out, &mut |_| false).await;
        assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
        assert_eq!(out.len(), fero_core::sftp::CHUNK_SIZE);

        // Rename, errors, delete.
        let renamed = join(&base, "renamed.bin");
        sftp.rename(&path, &renamed).await.unwrap();
        // Permissions: only the bits, the kind stays a file.
        sftp.set_permissions(&renamed, 0o100_640).await.unwrap();
        let st = sftp.stat(&renamed).await.unwrap();
        // Windows' OpenSSH keeps only what NTFS can say: the owner's bits.
        let bits = st.permissions.map(|p| p & 0o7777);
        if cfg!(windows) {
            assert_eq!(bits.map(|p| p & 0o700), Some(0o600), "{bits:?}");
        } else {
            assert_eq!(bits, Some(0o640));
        }
        assert_eq!(st.kind, EntryKind::File);
        match sftp.stat(&path).await {
            Err(Error::Sftp {
                kind: SftpErrorKind::NotFound,
                ..
            }) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
        assert!(matches!(
            sftp.list(&join(&base, "missing")).await,
            Err(Error::Sftp {
                kind: SftpErrorKind::NotFound,
                ..
            })
        ));
        // A directory that is not empty cannot be removed.
        assert!(sftp.remove_dir(&base).await.is_err());
        sftp.remove_file(&renamed).await.unwrap();
        sftp.remove_file(&resumed).await.unwrap();
        sftp.remove_dir(&base).await.unwrap();
        assert_eq!(parent(&base), remote_dir(&sshd));

        // The shell still works on the same connection.
        let out = session.exec("echo still-here").await.unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("still-here"));
        sftp.close().await.unwrap();
    });
}

#[cfg(unix)]
#[test]
fn hostile_names_are_sanitised_for_display_and_local_use() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    // Names a malicious server could send (created on the server side).
    let evil = "invoice\u{202E}fdp.exe";
    std::fs::write(sshd.dir.0.join(evil), b"x").unwrap();
    std::fs::write(sshd.dir.0.join("..evil"), b"x").unwrap();
    block_on(async {
        let session = sshd.connect_authenticated().await;
        let sftp = session.open_sftp().await.unwrap();
        let list = sftp.list(&remote_dir(&sshd)).await.unwrap();
        let e = list.iter().find(|e| e.name == evil).expect("listed");
        assert_eq!(e.display_name, "invoicefdp.exe");
        assert_eq!(
            fero_core::sanitize::local_file_name(&e.name).as_deref(),
            Some("invoicefdp.exe")
        );
        assert!(list.iter().any(|e| e.name == "..evil"));
    });
}

/// Throughput check, run by hand: `cargo test --test sftp -- --ignored --nocapture`.
#[test]
#[ignore = "benchmark"]
fn throughput() {
    let Some(sshd) = Sshd::start(SshdOptions::default()) else {
        return;
    };
    block_on(async {
        let session = sshd.connect_authenticated().await;
        let sftp = session.open_sftp().await.unwrap();
        let path = join(&remote_dir(&sshd), "big.bin");
        let bytes = data(64 << 20);
        let t = std::time::Instant::now();
        upload_all(&sftp, &bytes, &path, 0).await;
        let up = t.elapsed();
        let t = std::time::Instant::now();
        let back = download_all(&sftp, &path, 0).await;
        let down = t.elapsed();
        assert_eq!(back.len(), bytes.len());
        eprintln!(
            "64 MiB: upload {:.1} MiB/s, download {:.1} MiB/s",
            64.0 / up.as_secs_f64(),
            64.0 / down.as_secs_f64()
        );
    });
}
