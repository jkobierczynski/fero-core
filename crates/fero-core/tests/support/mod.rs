// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Test support: a throw-away, unprivileged OpenSSH server.
//!
//! This is test code only. Spawning `sshd`/`ssh-keygen` here does not
//! affect the library, which never spawns processes.
//!
//! If no `sshd` is found the tests are skipped, unless `FERO_REQUIRE_SSHD=1`
//! is set (as in CI), in which case they fail.

#![allow(dead_code)]

use std::future::Future;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fero_core::hostkeys::{HostKeyPolicy, KnownHostsStore, UnknownHostKey};
use fero_core::ssh::{AlgorithmPolicy, ConnectOptions, PrivateKey, Session, decode_private_key};
use fero_core::traits::{BoxFuture, BoxedStream, Connector, MemoryStorage, Storage, StorageKey};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Run an async test body on a fresh runtime.
pub fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    }
}

fn find_sshd() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("FERO_TEST_SSHD") {
        return Some(PathBuf::from(p));
    }
    let candidates: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\System32\OpenSSH\sshd.exe",
            r"C:\Program Files\Git\usr\bin\sshd.exe",
        ]
    } else {
        &["/usr/sbin/sshd", "/usr/bin/sshd", "/usr/local/sbin/sshd"]
    };
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

/// A tool (`ssh-keygen`, `ssh-agent`, `ssh-add`) from the same OpenSSH as `sshd`.
pub fn tool(sshd: &Path, name: &str) -> PathBuf {
    let dir = sshd.parent().unwrap();
    for d in [
        dir.to_path_buf(),
        dir.with_file_name("bin"),
        PathBuf::from("/usr/bin"),
    ] {
        let p = d.join(exe(name));
        if p.exists() {
            return p;
        }
    }
    PathBuf::from(exe(name))
}

fn required() -> bool {
    std::env::var("FERO_REQUIRE_SSHD").is_ok_and(|v| v == "1")
}

/// Path as OpenSSH config wants it (forward slashes on Windows).
pub fn cfg_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

pub fn current_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .expect("USER or USERNAME must be set")
}

/// A temporary directory removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!("fero-core-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if self.0.as_os_str().is_empty() {
            return;
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A free port no other sshd in this test process was given. The OS can
/// hand out a port again once the probe listener is closed, and on Windows
/// sshd binds with `SO_REUSEADDR`, which there lets a second sshd listen on
/// the same port beside the first: both come up, and a client reaches
/// whichever, with the wrong host key. So ports are never given twice.
fn fresh_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    // Probes held open together get different ports.
    let mut probes = Vec::new();
    loop {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        probes.push(l);
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port) {
            given.push(port);
            return port;
        }
    }
}

/// Generate a key pair with `ssh-keygen`; returns the private key path.
pub fn keygen(sshd: &Path, dir: &Path, name: &str, kind: &str) -> PathBuf {
    let path = dir.join(name);
    let mut cmd = Command::new(tool(sshd, "ssh-keygen"));
    cmd.args(["-q", "-t", kind, "-N", "", "-C", name, "-f"])
        .arg(&path);
    if kind == "rsa" {
        cmd.args(["-b", "3072"]);
    }
    let out = cmd
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stdin(Stdio::null())
        .output()
        .expect("run ssh-keygen");
    assert!(out.status.success(), "ssh-keygen failed: {out:?}");
    path
}

/// Kills a helper process (for example `ssh-agent`) when dropped.
pub struct KillOnDrop(pub Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `ssh-add` that talks to the agent used by the tests. On Windows that is
/// the system OpenSSH agent service, so use its own `ssh-add`.
pub fn agent_add_tool(sshd: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-add.exe")
    } else {
        tool(sshd, "ssh-add")
    }
}

pub fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

pub struct SshdOptions {
    pub host_key: &'static str,
    pub user_key: &'static str,
    pub extra_config: &'static str,
    /// Give the server a host certificate from a new CA ([`Sshd::ca_pub`]).
    pub host_cert: Option<HostCert>,
    /// A second host key of this type ([`Sshd::host2_pub`]).
    pub second_host_key: Option<&'static str>,
}

/// A host certificate's principals (`-n`) and validity (`-V`).
pub struct HostCert {
    pub principals: &'static str,
    pub validity: &'static str,
}

impl Default for SshdOptions {
    fn default() -> Self {
        Self {
            host_key: "ed25519",
            user_key: "ed25519",
            extra_config: "",
            host_cert: None,
            second_host_key: None,
        }
    }
}

/// A running, unprivileged `sshd` on 127.0.0.1.
pub struct Sshd {
    child: Child,
    pub sshd: PathBuf,
    pub port: u16,
    pub user: String,
    /// Host public key line (`type base64 comment`).
    pub host_pub: String,
    /// Path of the user's private key (in `authorized_keys`).
    pub user_key_path: PathBuf,
    /// The CA that signed the host certificate (`type base64 comment`).
    pub ca_pub: Option<String>,
    /// The second host key (`type base64 comment`).
    pub host2_pub: Option<String>,
    log: PathBuf,
    pub dir: TempDir,
}

impl Sshd {
    /// Start a server, or return `None` to skip the test.
    pub fn start(opts: SshdOptions) -> Option<Self> {
        let Some(sshd) = find_sshd() else {
            assert!(!required(), "FERO_REQUIRE_SSHD=1 but no sshd found");
            eprintln!("skipping: no sshd found (set FERO_TEST_SSHD)");
            return None;
        };
        eprintln!("using sshd: {}", sshd.display());
        let mut dir = TempDir::new("sshd");
        let d = dir.0.clone();
        let d = &d;
        let host = keygen(&sshd, d, "host", opts.host_key);
        let user_key_path = keygen(&sshd, d, "user", opts.user_key);
        std::fs::copy(d.join("user.pub"), d.join("authorized_keys")).unwrap();

        let host_pub = read(&d.join("host.pub")).trim().to_owned();
        let (host2_pub, host2_line) = match opts.second_host_key {
            None => (None, String::new()),
            Some(kind) => {
                let k = keygen(&sshd, d, "host2", kind);
                (
                    Some(read(&d.join("host2.pub")).trim().to_owned()),
                    format!("HostKey {}\n", cfg_path(&k)),
                )
            }
        };
        let (ca_pub, cert_line) = match &opts.host_cert {
            None => (None, String::new()),
            Some(c) => {
                let ca = keygen(&sshd, d, "ca", "ed25519");
                let out = Command::new(tool(&sshd, "ssh-keygen"))
                    .args(["-q", "-s"])
                    .arg(&ca)
                    .args([
                        "-I",
                        "test-host",
                        "-h",
                        "-n",
                        c.principals,
                        "-V",
                        c.validity,
                    ])
                    .arg(d.join("host.pub"))
                    .stdin(Stdio::null())
                    .output()
                    .expect("run ssh-keygen");
                assert!(out.status.success(), "ssh-keygen -s failed: {out:?}");
                (
                    Some(read(&d.join("ca.pub")).trim().to_owned()),
                    format!("HostCertificate {}\n", cfg_path(&d.join("host-cert.pub"))),
                )
            }
        };
        let user = current_user();
        // Picking a free port and binding it in sshd is racy when tests run
        // in parallel, so retry with a new port if this sshd does not come up.
        for _attempt in 0..5 {
            let port = fresh_port();
            let config = d.join("sshd_config");
            std::fs::write(
                &config,
                format!(
                    "Port {port}\n\
                     ListenAddress 127.0.0.1\n\
                     HostKey {host}\n\
                     AuthorizedKeysFile {ak}\n\
                     PidFile {pid}\n\
                     StrictModes no\n\
                     PubkeyAuthentication yes\n\
                     PasswordAuthentication no\n\
                     KbdInteractiveAuthentication no\n\
                     LogLevel VERBOSE\n\
                     Subsystem sftp internal-sftp\n\
                     {pam}\
                     {cert_line}\
                     {host2_line}\
                     {extra}\n",
                    host = cfg_path(&host),
                    ak = cfg_path(&d.join("authorized_keys")),
                    pid = cfg_path(&d.join("sshd.pid")),
                    pam = if cfg!(windows) { "" } else { "UsePAM no\n" },
                    extra = opts.extra_config,
                ),
            )
            .unwrap();
            let log = d.join("sshd.log");
            let child = Command::new(&sshd)
                .arg("-D")
                .arg("-e")
                .arg("-f")
                .arg(cfg_path(&config))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(&log).unwrap())
                .spawn()
                .expect("spawn sshd");
            let mut s = Self {
                child,
                sshd: sshd.clone(),
                port,
                user: user.clone(),
                host_pub: host_pub.clone(),
                user_key_path: user_key_path.clone(),
                ca_pub: ca_pub.clone(),
                host2_pub: host2_pub.clone(),
                log,
                dir,
            };
            if s.wait_ready() {
                return Some(s);
            }
            eprintln!(
                "sshd did not come up on port {port}, retrying:\n{}",
                s.log()
            );
            // Take the directory back so it is not removed with `s`.
            dir = std::mem::replace(&mut s.dir, TempDir(PathBuf::new()));
        }
        panic!("sshd failed to start five times");
    }

    /// Wait until this sshd logs that it listens on our port. Returns
    /// `false` if it exited (for example because the port was taken).
    fn wait_ready(&mut self) -> bool {
        let ready = format!("Server listening on 127.0.0.1 port {}", self.port);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if self.child.try_wait().unwrap().is_some() {
                return false;
            }
            if self.log().contains(&ready) && TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return true;
            }
            assert!(
                Instant::now() < deadline,
                "sshd did not start:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    pub fn user_key(&self) -> Arc<PrivateKey> {
        Arc::new(decode_private_key(&read(&self.user_key_path), None).unwrap())
    }

    pub fn options(&self) -> ConnectOptions {
        ConnectOptions::new("127.0.0.1", self.port, self.user.clone())
    }

    pub fn options_with(&self, algorithms: AlgorithmPolicy) -> ConnectOptions {
        self.options().with_algorithms(algorithms)
    }

    /// `known_hosts` storage that already trusts this server.
    pub fn trusted_storage(&self) -> Arc<MemoryStorage> {
        let s = Arc::new(MemoryStorage::new());
        s.write(
            &StorageKey::KnownHosts,
            format!("[127.0.0.1]:{} {}\n", self.port, self.host_pub).as_bytes(),
        )
        .unwrap();
        s
    }

    /// Connect trusting the server's key, and authenticate with the user key.
    pub async fn connect_authenticated(&self) -> Session {
        let storage = self.trusted_storage();
        let mut s = Session::connect(
            &self.options(),
            &TcpConnector,
            KnownHostsStore::new(storage),
            Arc::new(CountingPolicy::new(false)),
        )
        .await
        .unwrap_or_else(|e| panic!("connect: {e}\n{}", self.log()));
        let r = s.authenticate_key(self.user_key()).await.unwrap();
        assert!(r.is_success(), "auth failed: {r:?}\n{}", self.log());
        s
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("--- sshd log ---\n{}", self.log());
        }
    }
}

/// Plain TCP, as an application would provide it.
pub struct TcpConnector;

impl Connector for TcpConnector {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let s = tokio::net::TcpStream::connect((host, port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxedStream)
        })
    }
}

/// Host key policy that answers `accept` and counts how often it was asked.
pub struct CountingPolicy {
    accept: bool,
    pub asked: AtomicUsize,
}

impl CountingPolicy {
    pub fn new(accept: bool) -> Self {
        Self {
            accept,
            asked: AtomicUsize::new(0),
        }
    }

    pub fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl HostKeyPolicy for CountingPolicy {
    fn confirm_unknown<'a>(&'a self, key: &'a UnknownHostKey) -> BoxFuture<'a, bool> {
        assert!(key.fingerprint.starts_with("SHA256:"));
        self.asked.fetch_add(1, Ordering::SeqCst);
        let accept = self.accept;
        Box::pin(async move { accept })
    }
}
