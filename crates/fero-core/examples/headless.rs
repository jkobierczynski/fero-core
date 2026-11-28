// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Headless example: connect, run a command in a PTY, print the screen grid.
//!
//! ```text
//! cargo run --example headless -- --host HOST [--port 22] --user USER
//!     (--key FILE | --agent) [--known-hosts FILE] [--accept-new]
//!     [--command "uname -a"] [--cols 100] [--rows 10] [--allow-rsa]
//! ```
//!
//! This example plays the role of the application: it provides TCP, a
//! file-backed `known_hosts`, an agent connection and a host key prompt.
//! None of that lives in the library.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use fero_core::hostkeys::{HostKeyPolicy, KnownHostsStore, UnknownHostKey};
use fero_core::ssh::{
    AlgorithmPolicy, ChannelEvent, ConnectOptions, PtyRequest, Session, decode_private_key,
};
use fero_core::term::{Terminal, TerminalSettings};
use fero_core::traits::{AgentConnector, BoxFuture, BoxedStream, Connector, Storage, StorageKey};
use zeroize::Zeroizing;

struct Args {
    host: String,
    port: u16,
    user: String,
    key: Option<PathBuf>,
    agent: bool,
    known_hosts: PathBuf,
    accept_new: bool,
    command: String,
    cols: u16,
    rows: u16,
    allow_rsa: bool,
}

fn usage() -> ! {
    eprintln!(
        "usage: headless --host HOST [--port N] --user USER (--key FILE | --agent) \
         [--known-hosts FILE] [--accept-new] [--command CMD] [--cols N] [--rows N] [--allow-rsa]"
    );
    std::process::exit(2)
}

fn parse_args() -> Args {
    let mut a = Args {
        host: String::new(),
        port: 22,
        user: String::new(),
        key: None,
        agent: false,
        known_hosts: PathBuf::from("known_hosts"),
        accept_new: false,
        command: "uname -a".into(),
        cols: 100,
        rows: 10,
        allow_rsa: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "--host" => a.host = val(),
            "--port" => a.port = val().parse().unwrap_or_else(|_| usage()),
            "--user" => a.user = val(),
            "--key" => a.key = Some(PathBuf::from(val())),
            "--agent" => a.agent = true,
            "--known-hosts" => a.known_hosts = PathBuf::from(val()),
            "--accept-new" => a.accept_new = true,
            "--command" => a.command = val(),
            "--cols" => a.cols = val().parse().unwrap_or_else(|_| usage()),
            "--rows" => a.rows = val().parse().unwrap_or_else(|_| usage()),
            "--allow-rsa" => a.allow_rsa = true,
            _ => usage(),
        }
    }
    if a.host.is_empty() || a.user.is_empty() || (a.key.is_none() && !a.agent) {
        usage();
    }
    a
}

struct Tcp;

impl Connector for Tcp {
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let s = tokio::net::TcpStream::connect((host, port)).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxedStream)
        })
    }
}

/// `known_hosts` in a single file.
struct FileStorage(PathBuf);

impl Storage for FileStorage {
    fn read(&self, key: &StorageKey) -> io::Result<Option<Vec<u8>>> {
        match key {
            StorageKey::KnownHosts => match std::fs::read(&self.0) {
                Ok(d) => Ok(Some(d)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            _ => Ok(None),
        }
    }

    fn write(&self, key: &StorageKey, data: &[u8]) -> io::Result<()> {
        match key {
            StorageKey::KnownHosts => {
                let tmp = self.0.with_extension("tmp");
                std::fs::write(&tmp, data)?;
                std::fs::rename(&tmp, &self.0)
            }
            _ => Err(io::Error::other("unsupported storage key")),
        }
    }
}

/// Asks on the terminal, or accepts silently with `--accept-new`.
struct Prompt {
    accept_new: bool,
}

impl HostKeyPolicy for Prompt {
    fn confirm_unknown<'a>(&'a self, key: &'a UnknownHostKey) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            eprintln!(
                "The authenticity of host '{}' (port {}) can't be established.\n\
                 {} key fingerprint is {}.",
                key.host, key.port, key.algorithm, key.fingerprint
            );
            if self.accept_new {
                eprintln!("Accepting (--accept-new).");
                return true;
            }
            eprint!("Are you sure you want to continue connecting (yes/no)? ");
            let _ = io::stderr().flush();
            let mut line = String::new();
            let _ = io::stdin().lock().read_line(&mut line);
            line.trim() == "yes"
        })
    }
}

/// The agent from `SSH_AUTH_SOCK` (Unix) or the OpenSSH named pipe (Windows).
struct Agent;

impl AgentConnector for Agent {
    fn connect(&self) -> BoxFuture<'_, io::Result<BoxedStream>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                let path = std::env::var_os("SSH_AUTH_SOCK")
                    .ok_or_else(|| io::Error::other("SSH_AUTH_SOCK is not set"))?;
                let s = tokio::net::UnixStream::connect(path).await?;
                Ok(Box::new(s) as BoxedStream)
            }
            #[cfg(windows)]
            {
                let s = tokio::net::windows::named_pipe::ClientOptions::new()
                    .open(r"\\.\pipe\openssh-ssh-agent")?;
                Ok(Box::new(s) as BoxedStream)
            }
        })
    }
}

async fn run(args: Args) -> fero_core::Result<u32> {
    let options = ConnectOptions::new(&args.host, args.port, &args.user)
        .with_algorithms(AlgorithmPolicy::default().with_rsa_sha2(args.allow_rsa));
    let known_hosts = KnownHostsStore::new(Arc::new(FileStorage(args.known_hosts.clone())));
    let mut session = Session::connect(
        &options,
        &Tcp,
        known_hosts,
        Arc::new(Prompt {
            accept_new: args.accept_new,
        }),
    )
    .await?;
    if let Some(n) = session.negotiated() {
        eprintln!(
            "connected: kex={} hostkey={} cipher={}",
            n.kex, n.host_key, n.cipher
        );
    }

    let auth = if args.agent {
        session.authenticate_agent(&Agent).await?
    } else {
        let path = args.key.as_ref().expect("checked in parse_args");
        let text = Zeroizing::new(std::fs::read_to_string(path)?);
        let key = decode_private_key(&text, None)?;
        session.authenticate_key(Arc::new(key)).await?
    };
    if !auth.is_success() {
        eprintln!("authentication failed: {auth:?}");
        return Ok(255);
    }

    let pty = PtyRequest::new(u32::from(args.cols), u32::from(args.rows));
    let mut channel = session.open_exec(&args.command, Some(&pty)).await?;
    let mut term = Terminal::new(args.cols, args.rows, TerminalSettings::default());
    let mut status = 0;
    while let Some(event) = channel.next_event().await {
        match event {
            ChannelEvent::Data(d) | ChannelEvent::ExtendedData { data: d, .. } => {
                term.advance(&d);
                let resp = term.take_responses();
                if !resp.is_empty() {
                    channel.write(&resp).await?;
                }
            }
            ChannelEvent::ExitStatus(s) => status = s,
            ChannelEvent::ExitSignal { signal, .. } => {
                eprintln!("killed by signal {signal}");
                status = 255;
            }
            _ => {}
        }
    }
    session.disconnect().await?;

    let width = usize::from(args.cols);
    println!("+{}+", "-".repeat(width));
    for line in term.screen_lines() {
        let pad = width.saturating_sub(line.chars().count());
        println!("|{line}{}|", " ".repeat(pad));
    }
    println!("+{}+", "-".repeat(width));
    Ok(status)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = parse_args();
    match run(args).await {
        Ok(status) => ExitCode::from(u8::try_from(status).unwrap_or(255)),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(255)
        }
    }
}
