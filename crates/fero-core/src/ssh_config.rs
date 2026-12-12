// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski
//
// Ported from FeroSSH (crates/config/src/ssh_config.rs and pattern.rs at
// c99f390, MIT OR Apache-2.0, same author), trimmed to what fero-core's
// profiles can express, and with the file reading moved behind a trait.

//! OpenSSH's `ssh_config`: the hosts a user already has, as profiles.
//!
//! The rules follow `ssh_config(5)`: keywords are case-insensitive, the
//! first value found for a keyword wins (except `IdentityFile`,
//! `CertificateFile`, `SendEnv` and the forwards, which accumulate), and a
//! `Host` line matches when any of its patterns matches the name typed and
//! no `!` pattern does. `Match` takes `all`, `host`, `originalhost`,
//! `user`, `localuser`, `tagged`, `canonical` and `final` (with `!` to
//! negate); `Match exec`, `localnetwork` and unknown criteria never match,
//! so nothing is ever run to read a config.
//!
//! This module never touches the disk: the main file's text is passed in,
//! and `Include` lines are read through an [`Includes`] the application
//! provides.
//!
//! Hosts can be grouped: a comment line `# folder: Name` puts the hosts
//! after it in that folder, and hosts from an included file without such
//! a comment go in a folder named after the file.
//!
//! [`profile_for`] turns a name (an alias, or `user@alias:port`) into a
//! [`Profile`] with the settings fero-core can use; [`SshConfigHost::ignored`]
//! lists the keywords it set that are not used.

use crate::config::{AuthPreference, JumpHost, MAX_JUMPS, Profile};
use crate::forward::{Forward, ForwardKind, MAX_FORWARDS};

/// Settings for one host after applying the config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostConfig {
    /// `HostName`, as written (`%h` not yet expanded).
    pub hostname: Option<String>,
    /// `User`.
    pub user: Option<String>,
    /// `Port`.
    pub port: Option<u16>,
    /// `IdentityFile`, as written, before `~` and `%` expansion; see
    /// [`expand_path`].
    pub identity_files: Vec<String>,
    /// `Tag` (OpenSSH 9.4+).
    pub tag: Option<String>,
    /// `LocalForward`, `RemoteForward` and `DynamicForward` that parse, in
    /// order, with whether the line gave a listen address.
    forwards: Vec<(Forward, bool)>,
    /// `GatewayPorts`: forwards without a listen address listen on every
    /// interface.
    pub gateway_ports: Option<bool>,
    /// `ClearAllForwardings yes`: no forwards at all.
    pub clear_all_forwardings: Option<bool>,
    /// `ServerAliveInterval` in seconds; 0 turns keepalives off.
    pub server_alive_interval: Option<u32>,
    /// `ServerAliveCountMax`.
    pub server_alive_count_max: Option<u32>,
    /// `ConnectTimeout` in seconds.
    pub connect_timeout: Option<u32>,
    /// `ProxyJump` or `ProxyCommand`, whichever came first.
    pub proxy: Option<Proxy>,
    /// `ForwardAgent`.
    pub forward_agent: Option<bool>,
    /// `ForwardX11`.
    pub forward_x11: Option<bool>,
    /// `UpdateHostKeys` (`ask` counts as yes).
    pub update_host_keys: Option<bool>,
    /// `VerifyHostKeyDNS`.
    pub verify_host_key_dns: Option<crate::config::VerifyHostKeyDns>,
    /// Per `KexAlgorithms`, `Ciphers` and `MACs` (the first of each, as in
    /// OpenSSH): whether it names an algorithm only the legacy switch
    /// offers (with or without `+` or `^`).
    pub legacy_algorithms: [Option<bool>; 3],
    /// `CertificateFile`, as written.
    pub certificate_files: Vec<String>,
    /// `IdentitiesOnly`.
    pub identities_only: Option<bool>,
    /// `IdentityAgent`: `none`, `SSH_AUTH_SOCK`, or a socket or pipe.
    pub identity_agent: Option<String>,
    /// `SendEnv` patterns.
    pub send_env: Vec<String>,
    /// `SetEnv` pairs, first value of a name wins.
    pub set_env: Vec<(String, String)>,
    /// `RemoteCommand`; empty for `RemoteCommand none`.
    pub remote_command: Option<String>,
    /// `RequestTTY`.
    pub request_tty: Option<RequestTty>,
    /// `SessionType`.
    pub session_type: Option<SessionType>,
    /// `StrictHostKeyChecking`.
    pub strict_host_key_checking: Option<StrictHostKeyChecking>,
    /// `UserKnownHostsFile`; empty for `none`.
    pub user_known_hosts_files: Option<Vec<String>>,
    /// `HostKeyAlias`.
    pub host_key_alias: Option<String>,
    /// `AddressFamily`.
    pub address_family: Option<AddressFamily>,
}

/// `RequestTTY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestTty {
    /// `no`.
    No,
    /// `yes`.
    Yes,
    /// `force`.
    Force,
    /// `auto`: a terminal unless a `RemoteCommand` runs (the default).
    Auto,
}

/// `SessionType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionType {
    /// A shell or the `RemoteCommand` (the default).
    Default,
    /// Nothing: the connection only carries its forwards (`ssh -N`).
    None,
    /// A subsystem (`ssh -s`).
    Subsystem,
}

/// `StrictHostKeyChecking`. A changed key is never accepted, whatever
/// this says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StrictHostKeyChecking {
    /// Refuse unknown hosts.
    Yes,
    /// Ask (the default).
    Ask,
    /// `accept-new`, and `no` / `off`.
    AcceptNew,
}

/// `AddressFamily`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressFamily {
    /// `any`.
    Any,
    /// `inet`: IPv4 only.
    Inet,
    /// `inet6`: IPv6 only.
    Inet6,
}

/// How a host is reached when not directly.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Proxy {
    /// `ProxyJump none` or `ProxyCommand none`.
    Direct,
    /// `ProxyJump`: through these `[user@]host[:port]` (or aliases), in
    /// turn, as written.
    Jump(Vec<String>),
    /// `ProxyCommand`, split into the program and its arguments as `sh`
    /// would split it (quotes and backslashes), tokens not filled in.
    /// fero-core runs no programs; see [`profile_for`].
    Command(Vec<String>),
    /// `ProxyCommand` that needs a shell to run (a pipe, `;`, `&`,
    /// redirection, `$`, backquotes, a glob): the line as written.
    Shell(String),
}

/// `line` split into words as `sh` would split it: whitespace separates,
/// single quotes keep everything, double quotes keep all but `\"`, `\\`
/// (and `$` and backquotes, which are refused), and a backslash outside
/// quotes keeps the next character. `None` if the line needs a shell for
/// more than that, or a quote is not closed.
#[must_use]
pub fn shell_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            c @ ('"' | '\\') => word.push(c),
                            '$' | '`' => return None,
                            c => {
                                word.push('\\');
                                word.push(c);
                            }
                        },
                        '$' | '`' => return None,
                        c => word.push(c),
                    }
                }
            }
            '\\' => {
                in_word = true;
                word.push(chars.next()?);
            }
            '|' | '&' | ';' | '<' | '>' | '(' | ')' | '$' | '`' | '*' | '?' | '[' | '~' | '#'
            | '{' | '}' => {
                // `#` only starts a comment at a word's start; `~` and
                // braces only expand there, but are refused anywhere for
                // simplicity. `%` tokens are fine.
                if matches!(c, '#' | '~' | '{' | '}') && in_word {
                    word.push(c);
                } else {
                    return None;
                }
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        words.push(word);
    }
    Some(words)
}

/// What `Match` compares against besides the name typed.
#[derive(Debug, Clone, Copy, Default)]
pub struct MatchContext<'a> {
    /// The local user name (`Match localuser`, the default remote user).
    pub local_user: &'a str,
    /// The user given with the name (`user@host`), which wins over `User`.
    pub user: Option<&'a str>,
}

/// Reads the files an `Include` line names.
pub trait Includes {
    /// The files `pattern` names, in order, as (short name, text). The
    /// short name (usually the file name without extension) becomes the
    /// folder of hosts it lists. Relative patterns are relative to
    /// `~/.ssh`; `*` and `?` may appear in the file name.
    fn read(&self, pattern: &str) -> Vec<(String, String)>;
}

/// Ignores `Include` lines.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoIncludes;

impl Includes for NoIncludes {
    fn read(&self, _: &str) -> Vec<(String, String)> {
        Vec::new()
    }
}

impl HostConfig {
    /// The forwards to set up: none after `ClearAllForwardings yes`; with
    /// `GatewayPorts yes`, local and dynamic forwards without a listen
    /// address listen on every interface.
    #[must_use]
    pub fn active_forwards(&self) -> Vec<Forward> {
        if self.clear_all_forwardings == Some(true) {
            return Vec::new();
        }
        let gateway = self.gateway_ports == Some(true);
        self.forwards
            .iter()
            .map(|(f, explicit)| {
                let mut f = f.clone();
                if gateway && !explicit {
                    match &mut f {
                        Forward::Local { bind_address, .. }
                        | Forward::Dynamic { bind_address, .. } => "*".clone_into(bind_address),
                        Forward::Remote { .. } | Forward::RemoteDynamic { .. } => {}
                    }
                }
                f
            })
            .collect()
    }
}

/// Matches one pattern against `text`: `*` is any run of characters, `?`
/// one character, everything else literal and ASCII case-insensitive.
#[must_use]
pub fn match_pattern(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    // Iterative: on a mismatch, let the last `*` swallow one more
    // character. Never exponential.
    let (mut t, mut p) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || text.get(t).is_some_and(|x| x.eq_ignore_ascii_case(&c)) => {
                t += 1;
                p += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp + 1;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pattern
        .get(p..)
        .is_some_and(|rest| rest.iter().all(|&c| c == '*'))
}

/// A comma-separated pattern list, as `Match host` takes it: a matching
/// `!pattern` rejects, otherwise any matching pattern accepts.
fn match_pattern_list(list: &str, name: &str) -> bool {
    let mut matched = false;
    for pattern in list.split(',').filter(|p| !p.is_empty()) {
        match pattern.strip_prefix('!') {
            Some(negated) if match_pattern(name, negated) => return false,
            Some(_) => {}
            None => matched |= match_pattern(name, pattern),
        }
    }
    matched
}

/// The hosts on a `ProxyJump` line: comma-separated `[user@]host[:port]`,
/// each optionally as `ssh://…`. `None` when one does not parse; `none` is
/// [`Proxy::Direct`].
#[must_use]
pub fn parse_proxy_jump(text: &str) -> Option<Proxy> {
    let text = text.trim();
    if text.eq_ignore_ascii_case("none") {
        return Some(Proxy::Direct);
    }
    let mut hops = Vec::new();
    for hop in text.split(',') {
        let hop = hop.trim();
        let hop = hop.strip_prefix("ssh://").unwrap_or(hop);
        let hop = hop.strip_suffix('/').unwrap_or(hop);
        parse_destination(hop)?;
        hops.push(hop.to_owned());
    }
    (!hops.is_empty()).then_some(Proxy::Jump(hops))
}

/// Parses `[user@]host[:port]`; IPv6 literals go in brackets. `None` for
/// anything that could read as an option or a second host.
#[must_use]
pub fn parse_destination(text: &str) -> Option<(Option<String>, String, Option<u16>)> {
    let text = text.trim();
    let (user, rest) = match text.rsplit_once('@') {
        Some((u, r)) if !u.is_empty() => (Some(u.to_owned()), r),
        Some(_) => return None,
        None => (None, text),
    };
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None if after.is_empty() => None,
            None => return None,
        };
        (host, port)
    } else if rest.matches(':').count() == 1 {
        let (host, port) = rest.split_once(':')?;
        (host, Some(port.parse().ok()?))
    } else {
        (rest, None)
    };
    // A host with one colon reads back as `host:port`, so only an IPv6
    // address (two or more colons) may carry one.
    let valid = !host.is_empty()
        && !host.starts_with('-')
        && host.matches(':').count() != 1
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%'));
    if !valid || port == Some(0) || user.as_deref().is_some_and(|u| u.starts_with('-')) {
        return None;
    }
    Some((user, host.to_owned(), port))
}

/// A whole number of seconds (or a count), capped at a day.
fn seconds(args: &[String]) -> Option<u32> {
    args.first()?.parse::<u32>().ok().map(|n| n.min(86_400))
}

/// `yes` / `no` (and `true` / `false`).
fn flag(args: &[String]) -> Option<bool> {
    match args.first()?.to_ascii_lowercase().as_str() {
        "yes" | "true" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

/// Include files nest at most this deep, as in OpenSSH.
const MAX_INCLUDE_DEPTH: usize = 16;

/// About the most lines a config may grow to with its Includes read. A
/// file that includes itself twice (or `Include *` in `~/.ssh`, which
/// matches `config` itself) would otherwise expand to n^16 copies.
const MAX_LINES: usize = 1 << 16;

/// One line with Includes expanded. Keywords `{` and `}` mark where an
/// included file starts and ends.
struct Line {
    keyword: String,
    args: Vec<String>,
    /// The text after the keyword, unsplit (`RemoteCommand` keeps quotes).
    raw: String,
    folder: Option<String>,
}

impl Line {
    fn mark(keyword: &str) -> Self {
        Self {
            keyword: keyword.to_owned(),
            args: Vec::new(),
            raw: String::new(),
            folder: None,
        }
    }
}

/// `# folder: Name` or `#folder Name`.
fn folder_comment(line: &str) -> Option<String> {
    let rest = line.trim().strip_prefix('#')?.trim_start();
    let head = rest.get(..6)?;
    if !head.eq_ignore_ascii_case("folder") {
        return None;
    }
    let name = rest.get(6..)?.trim_start_matches([':', ' ', '\t']).trim();
    Some(name.to_owned())
}

fn flatten(
    text: &str,
    folder: Option<String>,
    includes: &dyn Includes,
    depth: usize,
    out: &mut Vec<Line>,
) {
    let mut folder = folder;
    for raw in text.lines() {
        if let Some(name) = folder_comment(raw) {
            folder = (!name.is_empty()).then_some(name);
            continue;
        }
        let Some((keyword, args)) = split_line(raw) else {
            continue;
        };
        if out.len() >= MAX_LINES {
            return;
        }
        if keyword == "include" {
            if depth >= MAX_INCLUDE_DEPTH {
                continue;
            }
            for pattern in &args {
                for (stem, text) in includes.read(pattern) {
                    if out.len() >= MAX_LINES {
                        return;
                    }
                    let inner = folder.clone().or(Some(stem));
                    out.push(Line::mark("{"));
                    flatten(&text, inner, includes, depth + 1, out);
                    out.push(Line::mark("}"));
                }
            }
            continue;
        }
        out.push(Line {
            keyword,
            args,
            raw: rest_of_line(raw),
            folder: folder.clone(),
        });
    }
}

fn lines(text: &str, includes: &dyn Includes) -> Vec<Line> {
    let mut out = Vec::new();
    flatten(text, None, includes, 0, &mut out);
    out
}

/// A host to list: a `Host` pattern without wildcards.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostEntry {
    /// The alias.
    pub name: String,
    /// Its folder, from a `# folder:` comment or the included file.
    pub folder: Option<String>,
}

/// Every host named on a `Host` line, in file order, without duplicates.
/// Patterns with `*` or `?` and negated ones are not hosts one can pick.
#[must_use]
pub fn hosts(text: &str, includes: &dyn Includes) -> Vec<HostEntry> {
    let mut out: Vec<HostEntry> = Vec::new();
    for line in lines(text, includes) {
        if line.keyword != "host" {
            continue;
        }
        for pattern in line.args.iter().flat_map(|a| a.split(',')) {
            if pattern.is_empty()
                || pattern.starts_with('!')
                || pattern.contains(['*', '?'])
                || out.iter().any(|h| h.name.eq_ignore_ascii_case(pattern))
            {
                continue;
            }
            out.push(HostEntry {
                name: pattern.to_owned(),
                folder: line.folder.clone(),
            });
        }
    }
    out
}

/// The text after a line's keyword (and its `=`), trimmed.
fn rest_of_line(line: &str) -> String {
    let line = line.trim();
    let end = line
        .find(|c: char| c.is_ascii_whitespace() || c == '=')
        .unwrap_or(line.len());
    let rest = line.get(end..).unwrap_or_default().trim_start();
    rest.strip_prefix('=').unwrap_or(rest).trim().to_owned()
}

/// Splits a config line into keyword and arguments, honouring `=` and
/// double quotes.
fn split_line(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_ascii_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (keyword, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let mut args = Vec::new();
    let mut chars = rest.chars().peekable();
    while chars.peek().is_some() {
        while chars.next_if(char::is_ascii_whitespace).is_some() {}
        let mut arg = String::new();
        let mut quoted = false;
        let mut any = false;
        while let Some(&c) = chars.peek() {
            if c == '"' {
                quoted = !quoted;
                any = true;
                chars.next();
            } else if c.is_ascii_whitespace() && !quoted {
                break;
            } else {
                arg.push(c);
                any = true;
                chars.next();
            }
        }
        if any {
            args.push(arg);
        }
    }
    Some((keyword.to_ascii_lowercase(), args))
}

/// Space-separated `Host` patterns, each possibly negated.
fn host_line_matches(patterns: &[String], name: &str) -> bool {
    let mut matched = false;
    for p in patterns {
        if let Some(neg) = p.strip_prefix('!') {
            if match_pattern_list(neg, name) {
                return false;
            }
        } else if match_pattern_list(p, name) {
            matched = true;
        }
    }
    matched
}

/// A `LocalForward` / `RemoteForward` / `DynamicForward` line: the listen
/// side (`[addr:]port`) and, except for dynamic, the target
/// (`host:port`). A `RemoteForward` with no target is a remote SOCKS
/// forward. Unix sockets are not supported and are left out. Also says
/// whether a listen address was given.
fn config_forward(kind: ForwardKind, args: &[String]) -> Option<(Forward, bool)> {
    let listen = args.first()?;
    let explicit = listen.contains(':');
    let text = match (kind, args) {
        (ForwardKind::Dynamic | ForwardKind::Remote, [_]) => listen.clone(),
        (ForwardKind::Local | ForwardKind::Remote, [_, target]) => format!("{listen}:{target}"),
        _ => return None,
    };
    Forward::parse(kind, &text).ok().map(|f| (f, explicit))
}

/// Applies the config to the name typed, ignoring `Include`.
#[must_use]
pub fn resolve(text: &str, name: &str) -> HostConfig {
    resolve_for(text, name, &NoIncludes, &MatchContext::default())
}

/// Applies the config, with its included files, to the name typed, as
/// OpenSSH does: a first pass, then a second for `Match canonical` and
/// `Match final` blocks when there are any (host names are not
/// canonicalised, so both match only in that pass).
#[must_use]
pub fn resolve_for(
    text: &str,
    name: &str,
    includes: &dyn Includes,
    ctx: &MatchContext<'_>,
) -> HostConfig {
    let lines = lines(text, includes);
    let mut cfg = HostConfig::default();
    if apply(&lines, name, ctx, false, &mut cfg) {
        apply(&lines, name, ctx, true, &mut cfg);
    }
    cfg
}

/// One pass over the lines; returns whether a `Match` asked for the final
/// pass.
#[allow(clippy::too_many_lines)] // one arm per keyword
fn apply(
    lines: &[Line],
    name: &str,
    ctx: &MatchContext<'_>,
    final_pass: bool,
    cfg: &mut HostConfig,
) -> bool {
    let mut wants_final = false;
    // Lines before the first Host apply to every host.
    let mut active = true;
    // The state where each open Include started: a Host line inside an
    // included file does not leak into the file that included it, and an
    // Include in a block that does not match never matches.
    let mut outer: Vec<bool> = Vec::new();
    for Line {
        keyword, args, raw, ..
    } in lines
    {
        let args = args.clone();
        let first_lower = || args.first().map(|a| a.to_ascii_lowercase());
        match keyword.as_str() {
            "{" => outer.push(active),
            "}" => active = outer.pop().unwrap_or(active),
            "host" => active = outer.iter().all(|&a| a) && host_line_matches(&args, name),
            "match" => {
                let (matched, asks_final) = match_line_matches(&args, name, ctx, cfg, final_pass);
                wants_final |= asks_final;
                active = outer.iter().all(|&a| a) && matched;
            }
            _ if !active => {}
            "hostname" if cfg.hostname.is_none() => cfg.hostname = args.into_iter().next(),
            "user" if cfg.user.is_none() => cfg.user = args.into_iter().next(),
            "port" if cfg.port.is_none() => {
                cfg.port = args
                    .first()
                    .and_then(|p| p.parse().ok())
                    .filter(|&p| p != 0);
            }
            "identityfile" => {
                for f in args.into_iter().take(1) {
                    if !cfg.identity_files.contains(&f) {
                        cfg.identity_files.push(f);
                    }
                }
            }
            "certificatefile" => {
                for f in args.into_iter().take(1) {
                    if !cfg.certificate_files.contains(&f) {
                        cfg.certificate_files.push(f);
                    }
                }
            }
            "identitiesonly" if cfg.identities_only.is_none() => cfg.identities_only = flag(&args),
            "identityagent" if cfg.identity_agent.is_none() => {
                cfg.identity_agent = args.into_iter().next();
            }
            "forwardagent" if cfg.forward_agent.is_none() => cfg.forward_agent = flag(&args),
            "forwardx11" if cfg.forward_x11.is_none() => cfg.forward_x11 = flag(&args),
            "verifyhostkeydns" if cfg.verify_host_key_dns.is_none() => {
                use crate::config::VerifyHostKeyDns as V;
                cfg.verify_host_key_dns = match args.first().map(|a| a.to_ascii_lowercase()) {
                    Some(a) if a == "ask" => Some(V::Ask),
                    _ => flag(&args).map(|on| if on { V::Yes } else { V::No }),
                };
            }
            "updatehostkeys" if cfg.update_host_keys.is_none() => {
                cfg.update_host_keys = match args.first().map(|a| a.to_ascii_lowercase()) {
                    Some(a) if a == "ask" => Some(true),
                    _ => flag(&args),
                };
            }
            "kexalgorithms" | "ciphers" | "macs" => {
                let i = match keyword.as_str() {
                    "kexalgorithms" => 0,
                    "ciphers" => 1,
                    _ => 2,
                };
                if cfg.legacy_algorithms[i].is_none() {
                    // `-list` only removes.
                    cfg.legacy_algorithms[i] = args.first().map(|list| {
                        !list.starts_with('-')
                            && list
                                .trim_start_matches(['+', '^'])
                                .split(',')
                                .any(crate::ssh::is_legacy)
                    });
                }
            }
            "tag" if cfg.tag.is_none() => cfg.tag = args.into_iter().next(),
            "localforward" | "remoteforward" | "dynamicforward" => {
                let kind = match keyword.as_str() {
                    "localforward" => ForwardKind::Local,
                    "remoteforward" => ForwardKind::Remote,
                    _ => ForwardKind::Dynamic,
                };
                if let Some(f) = config_forward(kind, &args)
                    && !cfg.forwards.iter().any(|(g, _)| *g == f.0)
                {
                    cfg.forwards.push(f);
                }
            }
            "gatewayports" if cfg.gateway_ports.is_none() => cfg.gateway_ports = flag(&args),
            "clearallforwardings" if cfg.clear_all_forwardings.is_none() => {
                cfg.clear_all_forwardings = flag(&args);
            }
            "serveraliveinterval" if cfg.server_alive_interval.is_none() => {
                cfg.server_alive_interval = seconds(&args);
            }
            "serveralivecountmax" if cfg.server_alive_count_max.is_none() => {
                cfg.server_alive_count_max = seconds(&args).filter(|&n| n > 0);
            }
            "connecttimeout" if cfg.connect_timeout.is_none() => {
                cfg.connect_timeout = seconds(&args).filter(|&n| n > 0);
            }
            "proxyjump" if cfg.proxy.is_none() => {
                cfg.proxy = args.first().and_then(|a| parse_proxy_jump(a));
            }
            "proxycommand" if cfg.proxy.is_none() => {
                cfg.proxy = match args.as_slice() {
                    [] => None,
                    [one] if one.eq_ignore_ascii_case("none") => Some(Proxy::Direct),
                    _ => Some(match shell_words(raw) {
                        Some(argv) if !argv.is_empty() => Proxy::Command(argv),
                        _ => Proxy::Shell(raw.clone()),
                    }),
                };
            }
            "sendenv" => {
                for pattern in args {
                    if let Some(gone) = pattern.strip_prefix('-') {
                        // `-PATTERN` takes earlier names back (OpenSSH 8.7).
                        cfg.send_env.retain(|p| !match_pattern(p, gone));
                    } else if valid_env_name(&pattern.replace(['*', '?'], "A"))
                        && !cfg.send_env.contains(&pattern)
                    {
                        cfg.send_env.push(pattern);
                    }
                }
            }
            "setenv" => {
                for pair in args {
                    if let Some((k, v)) = pair.split_once('=')
                        && valid_env_name(k)
                        && !cfg.set_env.iter().any(|(n, _)| n == k)
                    {
                        cfg.set_env.push((k.to_owned(), v.to_owned()));
                    }
                }
            }
            "remotecommand" if cfg.remote_command.is_none() => {
                cfg.remote_command = Some(if raw.eq_ignore_ascii_case("none") {
                    String::new()
                } else {
                    raw.clone()
                });
            }
            "requesttty" if cfg.request_tty.is_none() => {
                cfg.request_tty = match first_lower().as_deref() {
                    Some("no" | "false") => Some(RequestTty::No),
                    Some("yes" | "true") => Some(RequestTty::Yes),
                    Some("force") => Some(RequestTty::Force),
                    Some("auto") => Some(RequestTty::Auto),
                    _ => None,
                };
            }
            "sessiontype" if cfg.session_type.is_none() => {
                cfg.session_type = match first_lower().as_deref() {
                    Some("none") => Some(SessionType::None),
                    Some("subsystem") => Some(SessionType::Subsystem),
                    Some("default") => Some(SessionType::Default),
                    _ => None,
                };
            }
            "stricthostkeychecking" if cfg.strict_host_key_checking.is_none() => {
                cfg.strict_host_key_checking = match first_lower().as_deref() {
                    Some("yes" | "true") => Some(StrictHostKeyChecking::Yes),
                    Some("ask") => Some(StrictHostKeyChecking::Ask),
                    Some("accept-new" | "no" | "false" | "off") => {
                        Some(StrictHostKeyChecking::AcceptNew)
                    }
                    _ => None,
                };
            }
            "userknownhostsfile" if cfg.user_known_hosts_files.is_none() && !args.is_empty() => {
                cfg.user_known_hosts_files = Some(match args.as_slice() {
                    [one] if one.eq_ignore_ascii_case("none") => Vec::new(),
                    files => files.to_vec(),
                });
            }
            "hostkeyalias" if cfg.host_key_alias.is_none() => {
                cfg.host_key_alias = args.into_iter().next();
            }
            "addressfamily" if cfg.address_family.is_none() => {
                cfg.address_family = match first_lower().as_deref() {
                    Some("any") => Some(AddressFamily::Any),
                    Some("inet") => Some(AddressFamily::Inet),
                    Some("inet6") => Some(AddressFamily::Inet6),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    wants_final
}

/// A name `SendEnv` and `SetEnv` may use: letters, digits and `_`, not
/// starting with a digit.
fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether a `Match` line matches, and whether it names `canonical` or
/// `final`. Criteria are ANDed; `!` negates one. `exec`, `localnetwork`,
/// `version` and unknown criteria never match, negated or not, so a block
/// meant for when a command fails does not apply everywhere.
fn match_line_matches(
    args: &[String],
    name: &str,
    ctx: &MatchContext<'_>,
    cfg: &HostConfig,
    final_pass: bool,
) -> (bool, bool) {
    let mut matched = true;
    let mut asks_final = false;
    let mut args = args.iter();
    if args.len() == 0 {
        return (false, false);
    }
    while let Some(word) = args.next() {
        let lower = word.to_ascii_lowercase();
        let (negate, criterion) = match lower.strip_prefix('!') {
            Some(c) => (true, c.to_owned()),
            None => (false, lower),
        };
        let result = match criterion.as_str() {
            "all" => true,
            "canonical" | "final" => {
                asks_final = true;
                final_pass
            }
            "host" | "originalhost" | "user" | "localuser" | "tagged" => {
                let Some(list) = args.next() else {
                    return (false, asks_final);
                };
                let subject = match criterion.as_str() {
                    "host" => cfg
                        .hostname
                        .as_deref()
                        .map_or_else(|| name.to_owned(), |h| expand_hostname(h, name)),
                    "originalhost" => name.to_owned(),
                    "user" => ctx
                        .user
                        .or(cfg.user.as_deref())
                        .unwrap_or(ctx.local_user)
                        .to_owned(),
                    "localuser" => ctx.local_user.to_owned(),
                    _ => cfg.tag.clone().unwrap_or_default(),
                };
                !subject.is_empty() && match_pattern_list(list, &subject)
            }
            _ => return (false, asks_final),
        };
        matched &= result != negate;
    }
    (matched, asks_final)
}

/// `%h` and `%%` in a `HostName`.
#[must_use]
pub fn expand_hostname(hostname: &str, name: &str) -> String {
    hostname
        .replace("%%", "\u{0}")
        .replace("%h", name)
        .replace('\u{0}', "%")
}

/// Expands `~` and the `%d %u %h %r %%` tokens in an `IdentityFile` path.
#[must_use]
pub fn expand_path(
    path: &str,
    home: &str,
    local_user: &str,
    host: &str,
    remote_user: &str,
) -> String {
    let path = match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => format!("{home}{rest}"),
        _ => path.to_owned(),
    };
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('d') => out.push_str(home),
            Some('u') => out.push_str(local_user),
            Some('h') => out.push_str(host),
            Some('r') => out.push_str(remote_user),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// The prefix of the ids of profiles made from the config.
pub const ID_PREFIX: &str = "ssh-config:";

/// What a profile is made from.
#[derive(Debug, Clone, Copy)]
pub struct ProfileContext<'a> {
    /// The home directory, for `~` and `%d`.
    pub home: &'a str,
    /// The local user name: the default remote user, `%u`,
    /// `Match localuser`.
    pub local_user: &'a str,
}

/// A host from the config, as a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SshConfigHost {
    /// The profile; its id is [`ID_PREFIX`] plus the destination, its
    /// jump hosts refer to such ids (see [`route`]).
    pub profile: Profile,
    /// Why it cannot be connected as configured (`ProxyCommand`), if so.
    /// Connecting anyway would bypass the proxy, so applications should
    /// refuse, unless they run the profile's
    /// [`proxy_command`](Profile::proxy_command) themselves.
    pub blocked: Option<String>,
    /// Keywords set for this host that the profile does not use.
    pub ignored: Vec<&'static str>,
}

/// A `ProxyCommand`'s program and arguments with OpenSSH's tokens filled
/// into the arguments: `%h` the host name, `%p` the port, `%r` the remote
/// user, `%n` the name as typed, `%%` a `%`; other tokens stay as written.
/// The program itself is never filled in, so no host name can pick what
/// runs. `None` for an empty command. fero-core runs nothing.
#[must_use]
pub fn expand_proxy_command(
    argv: &[String],
    host: &str,
    port: u16,
    user: &str,
    alias: &str,
) -> Option<(String, Vec<String>)> {
    let (program, args) = argv.split_first()?;
    let expand = |arg: &String| {
        let mut out = String::with_capacity(arg.len());
        let mut chars = arg.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('h') => out.push_str(host),
                Some('p') => out.push_str(&port.to_string()),
                Some('r') => out.push_str(user),
                Some('n') => out.push_str(alias),
                Some('%') => out.push('%'),
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        }
        out
    };
    (!program.is_empty()).then(|| (program.clone(), args.iter().map(expand).collect()))
}

/// The profile for `destination`: an alias, or `user@alias:port`, resolved
/// through the config as `ssh destination` would. The user and port given
/// win over `User` and `Port`. `None` if `destination` does not parse.
///
/// Uses `HostName`, `User`, `Port`, the first `IdentityFile` (else the
/// agent), `ServerAliveInterval`, `ProxyJump` and the forwards (as many as
/// a profile may have). The group is the host's folder, if it has one.
#[must_use]
pub fn profile_for(
    text: &str,
    destination: &str,
    includes: &dyn Includes,
    ctx: &ProfileContext<'_>,
    folder: Option<&str>,
) -> Option<SshConfigHost> {
    let (user, alias, port) = parse_destination(destination)?;
    let cfg = resolve_for(
        text,
        &alias,
        includes,
        &MatchContext {
            local_user: ctx.local_user,
            user: user.as_deref(),
        },
    );
    let host = cfg
        .hostname
        .as_deref()
        .map_or_else(|| alias.clone(), |h| expand_hostname(h, &alias));
    let user = user
        .or_else(|| cfg.user.clone())
        .unwrap_or_else(|| ctx.local_user.to_owned());
    let mut p = Profile::new(destination.trim(), host.clone(), user.clone());
    p.id = format!("{ID_PREFIX}{}", destination.trim());
    p.port = port.or(cfg.port).unwrap_or(22);
    p.group = folder.unwrap_or_default().to_owned();
    // OpenSSH's `Tag` is one word; keep it if it is a usable tag.
    p.tags = cfg
        .tag
        .iter()
        .filter(|t| crate::config::valid_tag(t))
        .cloned()
        .collect();
    // `SessionType none` (`ssh -N`): only the forwards.
    if cfg.session_type == Some(SessionType::None) {
        p.kind = crate::config::Kind::Tunnels;
    }
    if let Some(f) = cfg.identity_files.first() {
        p.auth = AuthPreference::KeyFile {
            path: expand_path(f, ctx.home, ctx.local_user, &host, &user),
        };
    }
    if let Some(s) = cfg.server_alive_interval {
        p.keepalive_secs = s;
    }
    p.forward_agent = cfg.forward_agent == Some(true);
    p.forward_x11 = cfg.forward_x11 == Some(true);
    p.update_host_keys = cfg.update_host_keys != Some(false);
    p.verify_host_key_dns = cfg.verify_host_key_dns.unwrap_or_default();
    p.legacy_algorithms = cfg.legacy_algorithms.contains(&Some(true));
    let mut blocked = None;
    match &cfg.proxy {
        Some(Proxy::Jump(hops)) => {
            p.jump = hops
                .iter()
                .take(MAX_JUMPS)
                .map(|h| JumpHost::Profile(format!("{ID_PREFIX}{h}")))
                .collect();
        }
        // A command that only runs a proxy tool goes through that proxy
        // here, with no program run; any other needs the application.
        Some(Proxy::Command(argv)) => match crate::proxy::ProxyServer::from_command(argv) {
            Some(server) => p.proxy = Some(server),
            None => {
                p.proxy_command.clone_from(argv);
                blocked = Some(
                    "ProxyCommand runs a program; only the usual nc, ncat and connect proxy \
                     forms work without one"
                        .to_owned(),
                );
            }
        },
        Some(Proxy::Shell(_)) => {
            blocked = Some(
                "ProxyCommand needs a shell (a pipe, ;, &, redirection, $ or a pattern), \
                 which is not run"
                    .to_owned(),
            );
        }
        Some(Proxy::Direct) | None => {}
    }
    p.forwards = cfg
        .active_forwards()
        .into_iter()
        .filter(|f| f.validate().is_ok())
        .take(MAX_FORWARDS)
        .collect();
    let mut ignored = Vec::new();
    let mut note = |set: bool, keyword: &'static str| {
        if set {
            ignored.push(keyword);
        }
    };
    note(
        cfg.identity_files.len() > 1,
        "IdentityFile (all but the first)",
    );
    note(!cfg.certificate_files.is_empty(), "CertificateFile");
    note(cfg.identities_only.is_some(), "IdentitiesOnly");
    note(cfg.identity_agent.is_some(), "IdentityAgent");
    note(
        cfg.remote_command.as_deref().is_some_and(|c| !c.is_empty()),
        "RemoteCommand",
    );
    note(cfg.request_tty.is_some(), "RequestTTY");
    note(
        cfg.session_type.is_some_and(|t| t != SessionType::None),
        "SessionType",
    );
    note(!cfg.send_env.is_empty(), "SendEnv");
    note(!cfg.set_env.is_empty(), "SetEnv");
    note(
        cfg.strict_host_key_checking.is_some(),
        "StrictHostKeyChecking",
    );
    note(cfg.user_known_hosts_files.is_some(), "UserKnownHostsFile");
    note(cfg.host_key_alias.is_some(), "HostKeyAlias");
    note(cfg.address_family.is_some(), "AddressFamily");
    note(cfg.connect_timeout.is_some(), "ConnectTimeout");
    note(cfg.server_alive_count_max.is_some(), "ServerAliveCountMax");
    note(
        p.forwards.len() < cfg.active_forwards().len(),
        "forwards that cannot be used (Unix sockets, invalid, or too many)",
    );
    Some(SshConfigHost {
        profile: p,
        blocked,
        ignored,
    })
}

/// `host` and the profiles of its jump hosts (and theirs), resolved
/// through the config, for [`ProfileList::jump_chain`]. Hops that do not
/// parse are left out (the chain then reports them missing); loops stop
/// at [`MAX_JUMPS`] levels and are reported by `jump_chain`.
///
/// [`ProfileList::jump_chain`]: crate::config::ProfileList::jump_chain
#[must_use]
pub fn route(
    text: &str,
    host: &Profile,
    includes: &dyn Includes,
    ctx: &ProfileContext<'_>,
) -> Vec<SshConfigHost> {
    let mut out: Vec<SshConfigHost> = Vec::new();
    let mut todo: Vec<(String, usize)> = host
        .jump
        .iter()
        .filter_map(|j| match j {
            JumpHost::Profile(id) => Some((id.clone(), 1)),
            _ => None,
        })
        .collect();
    while let Some((id, depth)) = todo.pop() {
        let Some(dest) = id.strip_prefix(ID_PREFIX) else {
            continue;
        };
        if depth > MAX_JUMPS || out.iter().any(|h| h.profile.id == id) {
            continue;
        }
        let Some(h) = profile_for(text, dest, includes, ctx, None) else {
            continue;
        };
        for j in &h.profile.jump {
            if let JumpHost::Profile(next) = j {
                todo.push((next.clone(), depth + 1));
            }
        }
        out.push(h);
    }
    out
}

#[cfg(test)]
mod tests;
