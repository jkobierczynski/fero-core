// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski
// Ported from FeroSSH (crates/tmuxcc/src/command.rs, MIT OR Apache-2.0), so
// FeroSSH and FeroShell share and join each other's sessions.

//! Sharing a tmux session with other accounts on the same host, and
//! joining one: the lines typed at the shell to start control mode, and
//! the checks on account names and socket paths.
//!
//! A session shared with other accounts runs on a tmux server of its own,
//! at `/tmp/ferossh-share-<account>/default`, in a directory only that
//! account can write to (mode 0711). tmux's access list (`server-access`,
//! tmux 3.3 and later) says which other accounts may connect; the
//! [`super::Controller`] sets it once attached
//! ([`super::Controller::open_share`]) and takes it away again
//! ([`super::Controller::stop_sharing`]).
//!
//! The lines are `sh -c '...'` scripts, so they work from any login shell
//! (fish and csh too). They hold no single quote but the wrapper's own:
//! session and account names are checked or cleaned first.

/// Where an account's shared tmux server listens: a directory of its own
/// in `/tmp`, mode 0711 so that other accounts can reach the socket in it
/// but cannot add or swap anything there. The same as FeroSSH's.
pub const SHARE_DIR_PREFIX: &str = "/tmp/ferossh-share-";

/// A session name that is safe on a command line: letters, digits, `-`
/// and `_` (anything else becomes `_`), at most 64; `main` when empty.
#[must_use]
pub fn session_name(text: &str) -> String {
    let name: String = text
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if name.is_empty() {
        "main".to_owned()
    } else {
        name
    }
}

/// A Unix account name that is safe on a command line: letters, digits,
/// `_`, `.` and `-`, not starting with `-` or `.`, at most 32 (what
/// `useradd` takes). Anything else is refused, not cleaned: a cleaned name
/// could be someone else's account.
#[must_use]
pub fn account_name(text: &str) -> Option<String> {
    let name = text.trim();
    let ok = !name.is_empty()
        && name.len() <= 32
        && !name.starts_with(['-', '.'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    ok.then(|| name.to_owned())
}

/// The account names in `text` (separated by spaces, commas or
/// semicolons), each once; the first word that is not a valid name comes
/// back as the error.
///
/// # Errors
///
/// The first word that is not an [`account_name`].
pub fn account_names(text: &str) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for word in text
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|w| !w.is_empty())
    {
        let name = account_name(word).ok_or_else(|| word.to_owned())?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

/// The account whose shared server `path` (tmux's `#{socket_path}`) is,
/// if it is one.
#[must_use]
pub fn share_owner(path: &str) -> Option<String> {
    path.strip_prefix(SHARE_DIR_PREFIX)
        .and_then(|rest| rest.strip_suffix("/default"))
        .filter(|account| account_name(account).as_deref() == Some(*account))
        .map(str::to_owned)
}

/// Whether `path` is the socket of a shared tmux server.
#[must_use]
pub fn is_share_socket(path: &str) -> bool {
    share_owner(path).is_some()
}

/// The shell test that `$FEROSSH_SHARE` is a real directory (not a
/// link), owned by `owner` (a shell word) and mode 0711, so nobody else
/// can have put a socket of theirs there.
fn share_dir_ok(owner: &str) -> String {
    format!(
        "[ -n \"$(find \"$FEROSSH_SHARE\" -maxdepth 0 -type d -user {owner} -perm 711 2>/dev/null)\" ]"
    )
}

/// What to type at the shell (no Enter) to start, or attach to, session
/// `name` on this account's shared tmux server, in control mode. The
/// directory is made first if missing, and nothing starts unless it is
/// this account's own: anyone may make directories in `/tmp`, so another
/// account could have made it first. The socket stays private until
/// [`super::Controller::open_share`] has set who may connect.
#[must_use]
pub fn share_line(name: &str) -> String {
    format!(
        "sh -c 'FEROSSH_SHARE={SHARE_DIR_PREFIX}$(id -un); mkdir -m 711 \"$FEROSSH_SHARE\" 2>/dev/null; \
         if {}; then tmux -S \"$FEROSSH_SHARE/default\" -CC new-session -A -s {}; \
         else echo \"FeroShell: $FEROSSH_SHARE is not yours, so nothing was shared.\"; fi'",
        share_dir_ok("\"$(id -un)\""),
        session_name(name)
    )
}

/// What to type at the shell (no Enter) to join a shared session in
/// control mode: session `session` (or tmux's most recent one) of the
/// account `owner` shares, or of this account's own tmux for `None`.
/// Read-only unless `can_type`; never sizing the owner's windows
/// (`ignore-size`) or changing the session's environment (`-E`).
/// `owner` must be an [`account_name`] (anything else joins this
/// account's own tmux); its directory is checked to be its own before
/// connecting, so nobody can pose as it.
#[must_use]
pub fn join_line(owner: Option<&str>, session: Option<&str>, can_type: bool) -> String {
    let flags = if can_type {
        "ignore-size"
    } else {
        "read-only,ignore-size"
    };
    let target = session
        .map(|s| format!(" -t ={}", session_name(s)))
        .unwrap_or_default();
    match owner.and_then(account_name) {
        None => format!("tmux -CC attach-session -E -f {flags}{target}"),
        // A socket that is still private (the share was refused, or
        // stopped) says so, rather than tmux's bare "Permission denied".
        Some(owner) => format!(
            "sh -c 'FEROSSH_SHARE={SHARE_DIR_PREFIX}{owner}; if ! {}; then \
             echo \"FeroShell: {owner} is not sharing a tmux session on this host.\"; \
             elif [ ! -w \"$FEROSSH_SHARE/default\" ]; then \
             echo \"FeroShell: {owner} has not opened a shared session to other accounts \
             (the share was refused or stopped; ask them to share it with your account).\"; \
             else tmux -S \"$FEROSSH_SHARE/default\" -CC attach-session -E -f {flags}{target}; fi'",
            share_dir_ok(&owner)
        ),
    }
}

/// The first tmux with an access list (`server-access`): older ones let
/// anyone who can open the socket in.
pub const ACCESS_LIST_VERSION: (u32, u32) = (3, 3);

/// The first tmux that keeps a read-only account read-only in control
/// mode too. Before it, a read-only client running `tmux -C` can still
/// type into panes and run commands as the server's owner (`run-shell`),
/// so read-only access for another account would be a promise tmux does
/// not keep.
pub const READ_ONLY_VERSION: (u32, u32) = (3, 9);

/// Why [`super::Controller::open_share`] left the session private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The server is not this account's shared server (or not known yet).
    NotShareServer,
    /// tmux is older than [`ACCESS_LIST_VERSION`]: it cannot limit who
    /// connects. Its version.
    NoAccessList(String),
    /// Read-only was asked, but this tmux (older than
    /// [`READ_ONLY_VERSION`], or a development build) does not keep
    /// another account read-only. Its version.
    NotReadOnly(String),
    /// No accounts were given.
    NoAccounts,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotShareServer => f.write_str(
                "This tmux is not the shared server for your account, so the session stays private.",
            ),
            Self::NoAccessList(v) => write!(
                f,
                "tmux {v} cannot limit which accounts connect (tmux {}.{} can), so this \
                 session stays private.",
                ACCESS_LIST_VERSION.0, ACCESS_LIST_VERSION.1
            ),
            Self::NotReadOnly(v) => write!(
                f,
                "tmux {v} does not keep another account read-only: through tmux control mode \
                 it can still type and run commands as you (fixed in tmux {}.{}; a development \
                 build may predate the fix). So this session stays private. Share it with \
                 \"Let them type\" only with someone you trust with your account.",
                READ_ONLY_VERSION.0, READ_ONLY_VERSION.1
            ),
            Self::NoAccounts => f.write_str("No accounts to share with."),
        }
    }
}

/// How Stop sharing ended the other accounts' access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    /// tmux confirms no other account may connect any more.
    Stopped,
    /// tmux still lets these in.
    Left(Vec<String>),
    /// tmux did not list who may connect, so it cannot be confirmed.
    Unlisted,
    /// The session is on the private server: nobody else can reach it.
    Private,
    /// The server's socket is not known, so nobody was taken off.
    Unknown,
}

/// What Stop sharing did ([`super::Event::Unshared`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unshared {
    /// The other accounts' access.
    pub access: Access,
    /// Whether the session's clients could be listed.
    pub listed: bool,
    /// Read-only clients detached.
    pub detached: usize,
    /// Read-only clients tmux did not detach (gone already, or not).
    pub missed: usize,
}

impl Unshared {
    /// What to tell the user, in plain words.
    #[must_use]
    pub fn text(&self) -> String {
        let mut watchers = match (self.listed, self.detached) {
            (false, _) => {
                "FeroShell could not list this session's watchers, so none were detached."
                    .to_owned()
            }
            (true, 0) if self.missed == 0 => "Nobody was watching read-only.".to_owned(),
            (true, 0) => String::new(),
            (true, 1) => "1 read-only watcher was detached.".to_owned(),
            (true, n) => format!("{n} read-only watchers were detached."),
        };
        if self.missed > 0 {
            if !watchers.is_empty() {
                watchers.push(' ');
            }
            watchers.push_str(&format!(
                "tmux did not detach {} read-only watcher{}: they had left already, or they \
                 are still watching.",
                self.missed,
                if self.missed == 1 { "" } else { "s" }
            ));
        }
        let access = match &self.access {
            Access::Stopped => "Stopped sharing: tmux confirms no other account may connect to \
                                your shared tmux server. FeroShell also set its socket back to \
                                private (tmux does not say whether that worked; the access list \
                                is what keeps others out)."
                .to_owned(),
            Access::Left(left) => format!(
                "Sharing has NOT fully stopped: tmux still lets in {}. Try Stop sharing again, \
                 or run tmux server-access -d for them.",
                left.join(", ")
            ),
            Access::Unlisted => "Sharing may not have stopped: tmux did not list who may \
                                 connect, so FeroShell cannot confirm other accounts are off."
                .to_owned(),
            Access::Private => "This session is on your private tmux, which other accounts \
                                cannot reach, so nobody needed taking off."
                .to_owned(),
            Access::Unknown => "FeroShell could not tell which tmux server this session is on, \
                                so it took nobody off. Attach to the shared session and stop \
                                sharing there."
                .to_owned(),
        };
        format!("{access} {watchers}").trim_end().to_owned()
    }
}

/// The accounts besides `owner` and root that `server-access -l` (its
/// reply `lines`) lets in. Every entry counts, also names that would not
/// be accepted typed in: quoted, they can still be taken off. Only a line
/// in tmux's `NAME (R)` / `NAME (W)` form can be the owner or root (whom
/// tmux will not take off); any other line counts as still let in, so
/// nothing unknown is passed by.
#[must_use]
pub fn others_allowed(owner: &str, lines: &[Vec<u8>]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| {
            let text = String::from_utf8_lossy(line);
            let text = text.trim_end();
            match text
                .strip_suffix(" (R)")
                .or_else(|| text.strip_suffix(" (W)"))
            {
                Some(name) if name == "root" || name == owner => None,
                Some(name) if !name.is_empty() => Some(name.to_owned()),
                _ if text.is_empty() => None,
                _ => Some(text.to_owned()),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(session_name(" work "), "work");
        assert_eq!(session_name("a.b:c;rm -rf"), "a_b_c_rm_-rf");
        assert_eq!(session_name("it's"), "it_s");
        assert_eq!(session_name(""), "main");
    }

    #[test]
    fn accounts() {
        assert_eq!(account_name(" bob "), Some("bob".into()));
        assert_eq!(account_name("j.doe-2_x"), Some("j.doe-2_x".into()));
        for bad in [
            "",
            "-x",
            ".x",
            "a b",
            "a;b",
            "a$",
            "a'b",
            "a/b",
            &"x".repeat(33),
        ] {
            assert_eq!(account_name(bad), None, "{bad}");
        }
        assert_eq!(
            account_names("bob, carol  bob;dave"),
            Ok(vec!["bob".into(), "carol".into(), "dave".into()])
        );
        assert_eq!(account_names("bob $(rm)"), Err("$(rm)".into()));
        assert_eq!(account_names(" "), Ok(vec![]));
        assert!(is_share_socket("/tmp/ferossh-share-alice/default"));
        assert_eq!(
            share_owner("/tmp/ferossh-share-alice/default").as_deref(),
            Some("alice")
        );
        assert!(!is_share_socket("/tmp/tmux-1000/default"));
        assert!(!is_share_socket("/tmp/ferossh-share-a/b/default"));
        assert!(!is_share_socket("/tmp/ferossh-share-/default"));
        assert!(!is_share_socket("/tmp/ferossh-share-x y/default"));
    }

    #[test]
    fn join_and_share_lines() {
        assert_eq!(
            join_line(None, Some("pair"), false),
            "tmux -CC attach-session -E -f read-only,ignore-size -t =pair"
        );
        assert_eq!(
            join_line(None, None, true),
            "tmux -CC attach-session -E -f ignore-size"
        );
        let l = join_line(Some("alice"), Some("a b"), false);
        assert!(l.starts_with("sh -c 'FEROSSH_SHARE=/tmp/ferossh-share-alice; if ! [ -n "));
        assert!(l.ends_with("fi'"));
        assert!(l.contains("-user alice -perm 711"));
        assert!(l.contains("-CC attach-session -E -f read-only,ignore-size -t =a_b; fi'"));
        assert!(l.contains("elif [ ! -w \"$FEROSSH_SHARE/default\" ]"));
        // Only the sh -c wrapper's own quotes: nothing can close it early.
        assert_eq!(l.matches('\'').count(), 2);
        assert_eq!(
            join_line(Some("alice"), Some("x'y"), true)
                .matches('\'')
                .count(),
            2
        );
        // An owner that is no account name joins nothing of anyone's.
        assert_eq!(
            join_line(Some("x;y"), None, false),
            "tmux -CC attach-session -E -f read-only,ignore-size"
        );
        let s = share_line("pair");
        assert!(s.contains("mkdir -m 711 \"$FEROSSH_SHARE\""));
        assert!(s.contains("-user \"$(id -un)\" -perm 711"));
        assert!(s.contains("-CC new-session -A -s pair;"));
        assert!(s.starts_with("sh -c '"));
        assert!(s.ends_with("fi'"));
        assert_eq!(s.matches('\'').count(), 2);
        assert_eq!(share_line("a'b; x").matches('\'').count(), 2);
    }

    #[test]
    fn others_on_the_list() {
        let lines: Vec<Vec<u8>> = ["alice (W)", "root (W)", "bob (R)", "odd line", ""]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        assert_eq!(others_allowed("alice", &lines), ["bob", "odd line"]);
    }

    #[test]
    fn says_how_it_went() {
        let u = Unshared {
            access: Access::Stopped,
            listed: true,
            detached: 1,
            missed: 0,
        };
        assert!(u.text().starts_with("Stopped sharing"));
        assert!(u.text().ends_with("1 read-only watcher was detached."));
        let u = Unshared {
            access: Access::Left(vec!["bob".into()]),
            listed: false,
            detached: 0,
            missed: 0,
        };
        assert!(
            u.text()
                .contains("NOT fully stopped: tmux still lets in bob.")
        );
    }
}
