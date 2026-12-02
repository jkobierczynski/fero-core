// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! `known_hosts` handling and strict host key verification.
//!
//! The database is read and written in OpenSSH `known_hosts` format through
//! the [`Storage`] trait, so the application decides where it lives.
//!
//! Verification is strict:
//!
//! - a key marked `@revoked` is always rejected, for every host;
//! - if the host has recorded keys and the presented key is not one of them,
//!   the key has **changed** and the connection is blocked. There is no
//!   "connect anyway" path in the core. (Unlike OpenSSH, this also applies
//!   when the recorded keys are of a different type; the client prefers the
//!   recorded key types during negotiation, see
//!   [`KnownHosts::known_algorithms`].)
//! - only a host with no recorded key is **unknown**; the application asks
//!   the user through [`HostKeyPolicy`];
//! - a host **certificate** is accepted without asking when an
//!   `@cert-authority` line for the host names its CA and the certificate
//!   is valid for the host now ([`KnownHosts::check_certificate`]); any
//!   problem blocks the connection, as in OpenSSH. Certificates are only
//!   asked for from hosts with such a line.

use std::io;
use std::sync::Arc;

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::{Algorithm, Certificate, HashAlg, PublicKey};
use sha1::Sha1;

use crate::traits::{BoxFuture, Storage, StorageKey};

/// SHA-256 fingerprint of a key in OpenSSH format (`SHA256:…`).
#[must_use]
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// The name under which a host is recorded: `host` for port 22, otherwise
/// `[host]:port`, lower-cased as OpenSSH does.
#[must_use]
pub fn host_name(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

/// Result of looking up a presented host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyStatus {
    /// The key is recorded for this host.
    Known,
    /// Nothing is recorded for this host.
    Unknown,
    /// Keys are recorded for this host, and the presented key is not one of them.
    Changed {
        /// The keys recorded for this host.
        recorded: Vec<PublicKey>,
    },
    /// The key is marked `@revoked`.
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marker {
    None,
    Revoked,
    CertAuthority,
}

#[derive(Debug, Clone)]
enum Hosts {
    Patterns(Vec<String>),
    Hashed { salt: Vec<u8>, hash: Vec<u8> },
}

#[derive(Debug, Clone)]
struct Entry {
    marker: Marker,
    hosts: Hosts,
    key: PublicKey,
}

/// A parsed `known_hosts` database.
#[derive(Debug, Clone, Default)]
pub struct KnownHosts {
    entries: Vec<Entry>,
    skipped_lines: usize,
}

impl KnownHosts {
    /// Parse a `known_hosts` file. Lines that cannot be parsed are skipped
    /// (see [`KnownHosts::skipped_lines`]), as OpenSSH does.
    #[must_use]
    pub fn parse(data: &[u8]) -> Self {
        let text = String::from_utf8_lossy(data);
        let mut db = KnownHosts::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_line(line) {
                Some(entry) => db.entries.push(entry),
                None => db.skipped_lines += 1,
            }
        }
        db
    }

    /// Number of non-empty, non-comment lines that could not be parsed.
    #[must_use]
    pub fn skipped_lines(&self) -> usize {
        self.skipped_lines
    }

    /// Check a key presented by `host` on `port`.
    #[must_use]
    pub fn check(&self, host: &str, port: u16, key: &PublicKey) -> HostKeyStatus {
        if self
            .entries
            .iter()
            .any(|e| e.marker == Marker::Revoked && e.key.key_data() == key.key_data())
        {
            return HostKeyStatus::Revoked;
        }
        let recorded: Vec<PublicKey> = self.recorded(host, port).cloned().collect();
        if recorded.is_empty() {
            HostKeyStatus::Unknown
        } else if recorded.iter().any(|k| k.key_data() == key.key_data()) {
            HostKeyStatus::Known
        } else {
            HostKeyStatus::Changed { recorded }
        }
    }

    /// Key algorithms recorded for this host, in file order, without duplicates.
    /// The client puts these first in its host key preference so that a
    /// server with several keys presents the one we already know.
    #[must_use]
    pub fn known_algorithms(&self, host: &str, port: u16) -> Vec<Algorithm> {
        let mut algs = Vec::new();
        for key in self.recorded(host, port) {
            let alg = key.algorithm();
            if !algs.contains(&alg) {
                algs.push(alg);
            }
        }
        algs
    }

    /// Whether an `@cert-authority` line matches `host` on `port`: then
    /// host certificates are asked for.
    #[must_use]
    pub fn has_authority(&self, host: &str, port: u16) -> bool {
        self.authorities(host, port).next().is_some()
    }

    fn authorities<'a>(&'a self, host: &str, port: u16) -> impl Iterator<Item = &'a PublicKey> {
        let name = host_name(host, port);
        self.entries
            .iter()
            .filter(move |e| e.marker == Marker::CertAuthority && hosts_match(&e.hosts, &name))
            .map(|e| &e.key)
    }

    fn is_revoked(&self, key: &russh::keys::ssh_key::public::KeyData) -> bool {
        self.entries
            .iter()
            .any(|e| e.marker == Marker::Revoked && e.key.key_data() == key)
    }

    /// Check a host certificate `host` presented on `port`, at `now`
    /// (seconds since 1970), as OpenSSH does: a host certificate, no
    /// critical options, signed by a CA an `@cert-authority` line names for
    /// this host (the CA's signature verifying), neither CA nor certified
    /// key `@revoked`, valid now, and `host` among its principals (exactly;
    /// a certificate without principals is refused). `allow_rsa_sha2`: RSA
    /// CA keys allowed, with SHA-2 signatures only.
    ///
    /// # Errors
    /// What is wrong with it, as a sentence part ("has expired").
    pub fn check_certificate(
        &self,
        host: &str,
        port: u16,
        cert: &Certificate,
        now: u64,
        allow_rsa_sha2: bool,
    ) -> Result<(), String> {
        if cert.cert_type() != CertType::Host {
            return Err("is a user certificate, not a host certificate".into());
        }
        if !cert.critical_options().is_empty() {
            return Err("has critical options, which host certificates cannot have".into());
        }
        let ca = cert.signature_key();
        match ca.algorithm() {
            Algorithm::Ed25519 | Algorithm::Ecdsa { .. } => {}
            Algorithm::Rsa { .. } if allow_rsa_sha2 => {
                if cert.signature().algorithm().as_str() == "ssh-rsa" {
                    return Err("is signed with SHA-1 (ssh-rsa)".into());
                }
            }
            other => {
                return Err(format!(
                    "is signed by a {} CA key, which is not allowed",
                    other.as_str()
                ));
            }
        }
        if !self.authorities(host, port).any(|k| k.key_data() == ca) {
            return Err(format!(
                "is signed by a CA ({}) that known_hosts does not trust for this host",
                ca.fingerprint(HashAlg::Sha256)
            ));
        }
        if self.is_revoked(ca) {
            return Err("is signed by a revoked CA".into());
        }
        if self.is_revoked(cert.public_key()) {
            return Err("certifies a revoked key".into());
        }
        if cert.verify_signature().is_err() {
            return Err("has a CA signature that does not verify".into());
        }
        if now < cert.valid_after() {
            return Err("is not valid yet".into());
        }
        if now >= cert.valid_before() {
            return Err("has expired".into());
        }
        let host = host.to_ascii_lowercase();
        if cert.valid_principals().is_empty() {
            return Err("names no host (no principals)".into());
        }
        if !cert
            .valid_principals()
            .iter()
            .any(|p| p.to_ascii_lowercase() == host)
        {
            return Err(format!("is not for {host}"));
        }
        Ok(())
    }

    /// Whether `key` is marked `@revoked`.
    #[must_use]
    pub fn is_revoked_key(&self, key: &PublicKey) -> bool {
        self.is_revoked(key.key_data())
    }

    /// The keys recorded for `host` on `port`, when every line recording
    /// them names this host alone (hashed, or one plain name without
    /// wildcards): only such lines may be rewritten by an update. `None`
    /// otherwise.
    #[must_use]
    pub fn exclusive_keys(&self, host: &str, port: u16) -> Option<Vec<PublicKey>> {
        let name = host_name(host, port);
        let mut keys = Vec::new();
        for e in &self.entries {
            if e.marker != Marker::None || !hosts_match(&e.hosts, &name) {
                continue;
            }
            if !is_exclusive(&e.hosts, &name) {
                return None;
            }
            keys.push(e.key.clone());
        }
        Some(keys)
    }

    fn recorded<'a>(&'a self, host: &str, port: u16) -> impl Iterator<Item = &'a PublicKey> {
        let name = host_name(host, port);
        self.entries
            .iter()
            .filter(move |e| e.marker == Marker::None && hosts_match(&e.hosts, &name))
            .map(|e| &e.key)
    }
}

fn parse_line(line: &str) -> Option<Entry> {
    let mut rest = line;
    let mut marker = Marker::None;
    if let Some(r) = rest.strip_prefix('@') {
        let (m, r) = r.split_once(char::is_whitespace)?;
        marker = match m {
            "revoked" => Marker::Revoked,
            "cert-authority" => Marker::CertAuthority,
            _ => return None,
        };
        rest = r.trim_start();
    }
    let (hosts, key) = rest.split_once(char::is_whitespace)?;
    let hosts = parse_hosts(hosts)?;
    let key = PublicKey::from_openssh(key.trim()).ok()?;
    Some(Entry { marker, hosts, key })
}

fn parse_hosts(field: &str) -> Option<Hosts> {
    if let Some(h) = field.strip_prefix("|1|") {
        let (salt, hash) = h.split_once('|')?;
        let salt = BASE64.decode(salt.as_bytes()).ok()?;
        let hash = BASE64.decode(hash.as_bytes()).ok()?;
        return Some(Hosts::Hashed { salt, hash });
    }
    let patterns: Vec<String> = field
        .split(',')
        .filter(|p| !p.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    (!patterns.is_empty()).then_some(Hosts::Patterns(patterns))
}

fn hosts_match(hosts: &Hosts, name: &str) -> bool {
    match hosts {
        Hosts::Hashed { salt, hash } => {
            let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(salt) else {
                return false;
            };
            mac.update(name.as_bytes());
            mac.verify_slice(hash).is_ok()
        }
        Hosts::Patterns(patterns) => {
            let mut matched = false;
            for p in patterns {
                if let Some(neg) = p.strip_prefix('!') {
                    if glob(neg, name) {
                        return false;
                    }
                } else if glob(p, name) {
                    matched = true;
                }
            }
            matched
        }
    }
}

/// Whether a line's hosts are `name` alone.
fn is_exclusive(hosts: &Hosts, name: &str) -> bool {
    match hosts {
        Hosts::Hashed { .. } => true,
        Hosts::Patterns(p) => p.len() == 1 && p[0] == name,
    }
}

/// OpenSSH-style wildcard match: `*` matches any run, `?` one character.
fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// Format a `known_hosts` line for `host`/`port` and `key`.
///
/// With `hashed`, the host name is stored as `|1|salt|hmac` (like
/// `HashKnownHosts yes`), so the file does not reveal which hosts you use.
pub fn format_entry(host: &str, port: u16, key: &PublicKey, hashed: bool) -> io::Result<String> {
    let name = host_name(host, port);
    let mut key = key.clone();
    key.set_comment("");
    let key = key
        .to_openssh()
        .map_err(|e| io::Error::other(format!("cannot encode key: {e}")))?;
    let key = key.trim_end();
    if !hashed {
        return Ok(format!("{name} {key}"));
    }
    let mut salt = [0u8; 20];
    getrandom::fill(&mut salt).map_err(|e| io::Error::other(format!("no randomness: {e}")))?;
    let mut mac =
        Hmac::<Sha1>::new_from_slice(&salt).map_err(|e| io::Error::other(format!("hmac: {e}")))?;
    mac.update(name.as_bytes());
    let hash = mac.finalize().into_bytes();
    Ok(format!(
        "|1|{}|{} {key}",
        BASE64.encode(&salt),
        BASE64.encode(&hash)
    ))
}

/// What a `known_hosts` line is, as a known hosts manager lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    /// A trusted host key.
    HostKey,
    /// `@cert-authority`: a CA trusted to sign host certificates.
    CertAuthority,
    /// `@revoked`: a key that is always refused.
    Revoked,
    /// A line that verification skips: an unknown `@` marker, a hashed
    /// name or key that does not decode, or too few fields.
    Unreadable,
}

/// One line of a `known_hosts` database that is not blank or a comment.
#[derive(Debug, Clone)]
pub struct Listing {
    /// 1-based line number.
    pub line: usize,
    /// The line as it is in the file (without its line end), so a removal
    /// can check it is still there.
    pub text: String,
    /// What the line is.
    pub kind: LineKind,
    /// The host patterns as written; `None` for a hashed name
    /// (`|1|salt|hash`), which only a host name looked up can match.
    pub hosts: Option<String>,
    /// The key type the line names (`ssh-ed25519`, …).
    pub key_type: String,
    /// The key; `None` for an unreadable line.
    pub key: Option<PublicKey>,
    /// Whatever follows the key.
    pub comment: String,
    parsed: Option<Hosts>,
}

impl Listing {
    /// Whether verification of `host` on `port` would use this line: a
    /// hashed name is checked against the name, a pattern list matched with
    /// its wildcards and `!` negations.
    #[must_use]
    pub fn matches_host(&self, host: &str, port: u16) -> bool {
        self.parsed
            .as_ref()
            .is_some_and(|h| hosts_match(h, &host_name(host, port)))
    }
}

/// Every line of `known_hosts` data that is not blank or a comment, in
/// order, unreadable ones included so they can be found and removed.
#[must_use]
pub fn list(data: &[u8]) -> Vec<Listing> {
    String::from_utf8_lossy(data)
        .lines()
        .enumerate()
        .filter_map(|(i, line)| list_line(i + 1, line))
        .collect()
}

fn list_line(line_no: usize, line: &str) -> Option<Listing> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut fields = trimmed.split_ascii_whitespace();
    let first = fields.next()?;
    let host_field = if first.starts_with('@') {
        fields.next().unwrap_or_default()
    } else {
        first
    };
    let key_type = fields.next().unwrap_or_default().to_owned();
    let _key = fields.next();
    let comment = fields.collect::<Vec<_>>().join(" ");
    let entry = parse_line(trimmed);
    let kind = match entry.as_ref().map(|e| e.marker) {
        None => LineKind::Unreadable,
        Some(Marker::None) => LineKind::HostKey,
        Some(Marker::CertAuthority) => LineKind::CertAuthority,
        Some(Marker::Revoked) => LineKind::Revoked,
    };
    let hosts = (!host_field.starts_with("|1|")).then(|| host_field.to_owned());
    let (parsed, key) = match entry {
        Some(e) => (Some(e.hosts), Some(e.key)),
        None => (None, None),
    };
    Some(Listing {
        line: line_no,
        text: line.trim_end_matches(['\r', '\n']).to_owned(),
        kind,
        hosts,
        key_type,
        key,
        comment,
        parsed,
    })
}

/// The `known_hosts` database behind a [`Storage`].
#[derive(Clone)]
pub struct KnownHostsStore {
    storage: Arc<dyn Storage>,
    hash_new_entries: bool,
}

impl std::fmt::Debug for KnownHostsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnownHostsStore")
            .field("hash_new_entries", &self.hash_new_entries)
            .finish_non_exhaustive()
    }
}

impl KnownHostsStore {
    /// Use `storage` for [`StorageKey::KnownHosts`]. New entries are hashed.
    #[must_use]
    pub fn new(storage: Arc<dyn Storage>) -> Self {
        Self {
            storage,
            hash_new_entries: true,
        }
    }

    /// Choose whether new entries are written with hashed host names.
    #[must_use]
    pub fn hash_new_entries(mut self, hashed: bool) -> Self {
        self.hash_new_entries = hashed;
        self
    }

    /// Load the current database.
    pub fn load(&self) -> io::Result<KnownHosts> {
        Ok(KnownHosts::parse(
            &self
                .storage
                .read(&StorageKey::KnownHosts)?
                .unwrap_or_default(),
        ))
    }

    /// Apply what [`Session::host_key_update`](crate::ssh::Session::host_key_update)
    /// found: remove the lines of the keys the server no longer has (only
    /// lines naming this host alone), then append the new keys. Other
    /// lines, comments included, are kept as they are.
    ///
    /// # Errors
    /// Storage cannot be read or written, or a key cannot be encoded.
    pub fn apply_update(&self, update: &crate::ssh::HostKeyUpdate) -> io::Result<()> {
        let data = self
            .storage
            .read(&StorageKey::KnownHosts)?
            .unwrap_or_default();
        let name = host_name(&update.host, update.port);
        let mut out = String::new();
        for line in String::from_utf8_lossy(&data).lines() {
            let drop = parse_line(line.trim()).is_some_and(|e| {
                e.marker == Marker::None
                    && hosts_match(&e.hosts, &name)
                    && is_exclusive(&e.hosts, &name)
                    && update
                        .removed
                        .iter()
                        .any(|k| k.key_data() == e.key.key_data())
            });
            if !drop {
                out.push_str(line);
                out.push('\n');
            }
        }
        for key in &update.added {
            out.push_str(&format_entry(
                &update.host,
                update.port,
                key,
                self.hash_new_entries,
            )?);
            out.push('\n');
        }
        self.storage.write(&StorageKey::KnownHosts, out.as_bytes())
    }

    /// Append `key` for `host`/`port`. Existing lines are kept unchanged.
    pub fn add(&self, host: &str, port: u16, key: &PublicKey) -> io::Result<()> {
        let mut data = self
            .storage
            .read(&StorageKey::KnownHosts)?
            .unwrap_or_default();
        if !data.is_empty() && !data.ends_with(b"\n") {
            data.push(b'\n');
        }
        data.extend_from_slice(format_entry(host, port, key, self.hash_new_entries)?.as_bytes());
        data.push(b'\n');
        self.storage.write(&StorageKey::KnownHosts, &data)
    }
    /// Remove whole lines, each given by its 1-based number and its text
    /// as [`list`] showed it. Nothing is written when any of them is no
    /// longer there as listed (the database changed since): the error
    /// says so, and the caller lists it again. Kept lines are copied byte
    /// for byte, line ends included. Returns how many lines went.
    ///
    /// # Errors
    /// Storage cannot be read or written, or a line changed.
    pub fn remove_lines(&self, lines: &[(usize, String)]) -> io::Result<usize> {
        if lines.is_empty() {
            return Ok(0);
        }
        let raw = self
            .storage
            .read(&StorageKey::KnownHosts)?
            .unwrap_or_default();
        let parts: Vec<&[u8]> = raw.split_inclusive(|&b| b == b'\n').collect();
        for (n, expected) in lines {
            let found = n
                .checked_sub(1)
                .and_then(|i| parts.get(i))
                .is_some_and(|l| {
                    String::from_utf8_lossy(l).trim_end_matches(['\r', '\n']) == expected
                });
            if !found {
                return Err(io::Error::other(format!(
                    "known_hosts changed since it was listed (line {n}); nothing was removed"
                )));
            }
        }
        let mut out = Vec::with_capacity(raw.len());
        let mut removed = 0;
        for (i, part) in parts.into_iter().enumerate() {
            if lines.iter().any(|(n, _)| *n == i + 1) {
                removed += 1;
            } else {
                out.extend_from_slice(part);
            }
        }
        self.storage.write(&StorageKey::KnownHosts, &out)?;
        Ok(removed)
    }
}

/// Details of an unknown host key, shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnknownHostKey {
    /// Host as given by the caller.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Key algorithm, for example `ssh-ed25519`.
    pub algorithm: String,
    /// SHA-256 fingerprint (`SHA256:…`).
    pub fingerprint: String,
    /// The key itself (for an SSHFP check, say).
    pub key: PublicKey,
}

impl UnknownHostKey {
    /// The details of `key`, presented by `host` on `port`.
    #[must_use]
    pub fn new(host: &str, port: u16, key: &PublicKey) -> Self {
        Self {
            host: host.to_owned(),
            port,
            algorithm: key.algorithm().as_str().to_owned(),
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            key: key.clone(),
        }
    }
}

/// Decides about host keys that are not recorded yet.
///
/// Changed and revoked keys never reach the policy: the core blocks them.
pub trait HostKeyPolicy: Send + Sync {
    /// Show the fingerprint and ask the user. Return `true` to trust the key;
    /// it is then recorded in `known_hosts`.
    fn confirm_unknown<'a>(&'a self, key: &'a UnknownHostKey) -> BoxFuture<'a, bool>;
}

/// A [`HostKeyPolicy`] that rejects every unknown key (non-interactive use).
#[derive(Debug, Clone, Copy, Default)]
pub struct RejectUnknown;

impl HostKeyPolicy for RejectUnknown {
    fn confirm_unknown<'a>(&'a self, _key: &'a UnknownHostKey) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::MemoryStorage;

    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAuH1Ylu6K96R40HMv0swGT1kHvvAvKlsI3jcV6AbxLA";
    const KEY_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILD9CB+QQtrtJGxuJaZJjWP21wnWGjzGRxrLaBL1cDMV";
    const KEY_C: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINRI0Mq6RkGr0w6y4DxUpV6jV6f6iO6oibAS+lMDpUoC";
    const KEY_E: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKf1Jyt0Qf+CZHcw2tgahPTL+Rt1FLIiq3h5heUYRysNqPDXL6ViKvp5jseGbg/7UKh3Y48HcNYkYHVqcp+KAQU=";

    fn key(s: &str) -> PublicKey {
        PublicKey::from_openssh(s).unwrap()
    }

    #[test]
    fn fingerprint_matches_ssh_keygen() {
        // `ssh-keygen -lf` output for KEY_A.
        assert_eq!(
            fingerprint(&key(KEY_A)),
            "SHA256:/FqNx4tww3M2Ha2Ug3s9Y0d1kk8/6Q4Qi9xYYmLwMHs"
        );
    }

    #[test]
    fn plain_entries() {
        let db = KnownHosts::parse(
            format!(
                "# comment\n\nexample.com,192.0.2.1 {KEY_A} a comment\n[example.com]:2222 {KEY_B}\n"
            )
            .as_bytes(),
        );
        assert_eq!(db.skipped_lines(), 0);
        assert_eq!(
            db.check("example.com", 22, &key(KEY_A)),
            HostKeyStatus::Known
        );
        assert_eq!(
            db.check("EXAMPLE.com", 22, &key(KEY_A)),
            HostKeyStatus::Known
        );
        assert_eq!(db.check("192.0.2.1", 22, &key(KEY_A)), HostKeyStatus::Known);
        assert_eq!(
            db.check("example.com", 2222, &key(KEY_B)),
            HostKeyStatus::Known
        );
        assert_eq!(
            db.check("example.org", 22, &key(KEY_A)),
            HostKeyStatus::Unknown
        );
        assert_eq!(
            db.check("example.com", 2200, &key(KEY_A)),
            HostKeyStatus::Unknown
        );
        match db.check("example.com", 22, &key(KEY_C)) {
            HostKeyStatus::Changed { recorded } => {
                assert_eq!(recorded.len(), 1);
                assert_eq!(recorded[0].key_data(), key(KEY_A).key_data());
            }
            other => panic!("expected Changed, got {other:?}"),
        }
    }

    #[test]
    fn hashed_entries_from_ssh_keygen() {
        // Produced by `ssh-keygen -H` from "example.com KEY_A" and
        // "[example.com]:2222 KEY_B".
        let db = KnownHosts::parse(
            format!(
                "|1|sz9XORuL7U/So5jBoz0pmxgQHaw=|hz7szGvx/hvDGAX2WW47Zh2Xyuo= {KEY_A}\n\
                 |1|HHqhZswTxDbBGDPQtTZwkWKrUF4=|cyX9w+RPrlTBbFVh4iqIRjfNUpI= {KEY_B}\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            db.check("example.com", 22, &key(KEY_A)),
            HostKeyStatus::Known
        );
        assert_eq!(
            db.check("example.com", 2222, &key(KEY_B)),
            HostKeyStatus::Known
        );
        assert_eq!(
            db.check("example.net", 22, &key(KEY_A)),
            HostKeyStatus::Unknown
        );
        assert!(matches!(
            db.check("example.com", 22, &key(KEY_B)),
            HostKeyStatus::Changed { .. }
        ));
    }

    #[test]
    fn wildcards_and_negation() {
        let db = KnownHosts::parse(format!("*.example.com,!bad.example.com {KEY_A}\n").as_bytes());
        assert_eq!(
            db.check("a.example.com", 22, &key(KEY_A)),
            HostKeyStatus::Known
        );
        assert_eq!(
            db.check("bad.example.com", 22, &key(KEY_A)),
            HostKeyStatus::Unknown
        );
        assert_eq!(
            db.check("example.com", 22, &key(KEY_A)),
            HostKeyStatus::Unknown
        );
        assert!(glob("h?st*", "host-1"));
        assert!(!glob("h?st", "hoost"));
        assert!(glob("*", ""));
    }

    #[test]
    fn different_key_type_counts_as_changed() {
        let db = KnownHosts::parse(format!("example.com {KEY_E}\n").as_bytes());
        assert!(matches!(
            db.check("example.com", 22, &key(KEY_A)),
            HostKeyStatus::Changed { .. }
        ));
        assert_eq!(
            db.known_algorithms("example.com", 22),
            vec![key(KEY_E).algorithm()]
        );
    }

    #[test]
    fn revoked_wins_for_every_host() {
        let db = KnownHosts::parse(
            format!("@revoked * {KEY_A}\nexample.com {KEY_A}\nother.com {KEY_B}\n").as_bytes(),
        );
        assert_eq!(
            db.check("example.com", 22, &key(KEY_A)),
            HostKeyStatus::Revoked
        );
        assert_eq!(
            db.check("unrelated", 22, &key(KEY_A)),
            HostKeyStatus::Revoked
        );
        assert_eq!(db.check("other.com", 22, &key(KEY_B)), HostKeyStatus::Known);
    }

    #[test]
    fn cert_authority_lines_are_not_host_keys() {
        let db = KnownHosts::parse(format!("@cert-authority *.example.com {KEY_A}\n").as_bytes());
        assert_eq!(
            db.check("a.example.com", 22, &key(KEY_A)),
            HostKeyStatus::Unknown
        );
    }

    #[test]
    fn comment_does_not_matter() {
        let db = KnownHosts::parse(format!("example.com {KEY_A} old-comment\n").as_bytes());
        let mut k = key(KEY_A);
        k.set_comment("new-comment");
        assert_eq!(db.check("example.com", 22, &k), HostKeyStatus::Known);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let db = KnownHosts::parse(
            format!("garbage\nexample.com ssh-ed25519 !!!\n@bogus x {KEY_A}\nok.com {KEY_A}\n")
                .as_bytes(),
        );
        assert_eq!(db.skipped_lines(), 3);
        assert_eq!(db.check("ok.com", 22, &key(KEY_A)), HostKeyStatus::Known);
    }

    #[test]
    fn store_adds_plain_and_hashed_entries() {
        let storage = Arc::new(MemoryStorage::new());
        storage
            .write(
                &StorageKey::KnownHosts,
                format!("keep.me {KEY_C}").as_bytes(),
            )
            .unwrap();
        let plain = KnownHostsStore::new(storage.clone()).hash_new_entries(false);
        plain.add("Host.Example", 2222, &key(KEY_A)).unwrap();
        let hashed = KnownHostsStore::new(storage.clone());
        hashed.add("hashed.example", 22, &key(KEY_B)).unwrap();

        let text =
            String::from_utf8(storage.read(&StorageKey::KnownHosts).unwrap().unwrap()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], format!("keep.me {KEY_C}"));
        assert_eq!(lines[1], format!("[host.example]:2222 {KEY_A}"));
        assert!(lines[2].starts_with("|1|"));
        assert!(!lines[2].contains("hashed.example"));

        let db = plain.load().unwrap();
        assert_eq!(
            db.check("host.example", 2222, &key(KEY_A)),
            HostKeyStatus::Known
        );
        assert_eq!(
            db.check("hashed.example", 22, &key(KEY_B)),
            HostKeyStatus::Known
        );
        assert_eq!(db.check("keep.me", 22, &key(KEY_C)), HostKeyStatus::Known);
    }

    #[test]
    fn lists_every_kind_of_line_and_matches_hashed_names() {
        let key = key(KEY_A);
        let ka = KEY_A;
        let hashed = format_entry("hashed.example", 2222, &key, true).unwrap();
        let data = format!(
            "# comment\n\nplain.example,*.wild {ka} my note\n@cert-authority *.ca {ka}\n\
             @revoked * {ka}\n@bogus x {ka}\nbroken ssh-ed25519 AAAA\n{hashed}\r\n"
        );
        let l = list(data.as_bytes());
        let kinds: Vec<LineKind> = l.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            [
                LineKind::HostKey,
                LineKind::CertAuthority,
                LineKind::Revoked,
                LineKind::Unreadable,
                LineKind::Unreadable,
                LineKind::HostKey,
            ]
        );
        assert_eq!(l[0].line, 3);
        assert_eq!(l[0].hosts.as_deref(), Some("plain.example,*.wild"));
        assert_eq!(l[0].comment, "my note");
        assert_eq!(l[0].key_type, "ssh-ed25519");
        assert!(l[0].key.is_some() && l[3].key.is_none());
        assert!(l[0].matches_host("a.wild", 22));
        assert!(!l[0].matches_host("plain.example", 2222));
        assert_eq!(l[5].hosts, None);
        assert_eq!(l[5].text, hashed);
        assert!(l[5].matches_host("hashed.example", 2222));
        assert!(!l[5].matches_host("hashed.example", 22));
    }

    #[test]
    fn removes_listed_lines_only_when_unchanged() {
        let ka = KEY_B;
        let storage = Arc::new(MemoryStorage::new());
        let data = format!("# keep\r\na {ka}\r\nb {ka}\nc {ka}");
        storage
            .write(&StorageKey::KnownHosts, data.as_bytes())
            .unwrap();
        let store = KnownHostsStore::new(storage.clone());
        let l = list(data.as_bytes());
        let pick = |i: usize| (l[i].line, l[i].text.clone());
        // A stale pick removes nothing.
        let err = store.remove_lines(&[pick(0), (3, "changed".into())]);
        assert!(err.is_err());
        assert_eq!(
            storage.read(&StorageKey::KnownHosts).unwrap().unwrap(),
            data.as_bytes()
        );
        assert_eq!(store.remove_lines(&[pick(0), pick(2)]).unwrap(), 2);
        assert_eq!(
            String::from_utf8(storage.read(&StorageKey::KnownHosts).unwrap().unwrap()).unwrap(),
            format!("# keep\r\nb {ka}\n")
        );
        assert_eq!(store.remove_lines(&[]).unwrap(), 0);
    }
}
