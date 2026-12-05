// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! tmux control mode (`tmux -CC`): the protocol, without I/O.
//!
//! In control mode tmux does not draw a screen. It sends a line-based
//! protocol instead: pane output, window and layout changes, and replies to
//! commands. A client draws each pane itself, so tmux windows can become
//! native tabs and panes native splits. See "CONTROL MODE" in `tmux(1)`.
//!
//! The pieces, each fed with bytes and returning values (the caller does
//! all I/O):
//!
//! - [`Demux`] splits a shell channel's output into ordinary terminal bytes
//!   and control-mode lines. `tmux -CC` announces control mode with the DCS
//!   sequence `ESC P 1000 p` and ends it with `ESC \` on a line of its own,
//!   so typing `tmux -CC` into a shell switches over and back by itself.
//! - [`Controller`] tracks the session's windows, layouts and panes from
//!   those lines and turns them into [`Event`]s for the UI. It also writes
//!   the commands the UI needs (send keys, resize, split, …) into an outbox
//!   that the caller sends on the same channel.
//! - [`Layout`] parses tmux's layout strings into a tree of cells.
//!
//! Everything that comes from the server is untrusted: names are sanitised
//! with [`crate::sanitize::single_line`], ids are parsed strictly, buffered
//! output is bounded, and command arguments are quoted so a name can never
//! become a second command.
//!
//! Requires tmux 3.0 or later (`send-keys -H`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;

use crate::sanitize;

pub mod saved;
pub mod share;

/// The `refresh-client -B` subscription that follows the session's saved
/// layout (the same name FeroSSH uses).
const LAYOUT_SUBSCRIPTION: &str = "ferossh-layout";

/// Start of control mode: DCS `ESC P 1000 p`.
pub const START: &[u8] = b"\x1bP1000p";

/// Lines of scrollback fetched for each pane when attaching.
pub const DEFAULT_HISTORY: u32 = 2000;

/// Output kept for a pane tmux has not described yet.
const MAX_BUFFERED: usize = 1 << 20;

/// At most this many sessions are listed.
const MAX_SESSIONS: usize = 500;

/// Longest control-mode line accepted; longer lines are dropped.
const MAX_LINE: usize = 16 << 20;

/// Input bytes per `send-keys` command.
const KEYS_PER_COMMAND: usize = 256;

macro_rules! id_type {
    ($name:ident, $prefix:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub u32);

        impl $name {
            /// Parse the tmux form, for example
            #[doc = concat!("`", $prefix, "3`.")]
            #[must_use]
            pub fn parse(s: &str) -> Option<Self> {
                let digits = s.strip_prefix($prefix)?;
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                digits.parse().ok().map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($prefix, "{}"), self.0)
            }
        }
    };
}

id_type!(PaneId, "%", "A tmux pane id (`%3`).");
id_type!(WindowId, "@", "A tmux window id (`@2`).");
id_type!(SessionId, "$", "A tmux session id (`$1`).");

/// Decode the octal escapes (`\ooo`) tmux uses in `%output`.
#[must_use]
pub fn decode_output(escaped: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(escaped.len());
    let mut i = 0;
    while i < escaped.len() {
        let b = escaped[i];
        if b == b'\\'
            && i + 3 < escaped.len()
            && escaped[i + 1..i + 4]
                .iter()
                .all(|d| (b'0'..=b'7').contains(d))
        {
            let v = escaped[i + 1..i + 4]
                .iter()
                .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
            out.push(u8::try_from(v & 0xff).unwrap_or(0));
            i += 4;
        } else {
            out.push(b);
            i += 1;
        }
    }
    out
}

/// Whether tmux `version` (as `display -p '#{version}'` gives it: `3.4`,
/// `3.3a`, `next-3.5`, `openbsd-7.4`…) is `major.minor` or later. A
/// version that cannot be read counts as too old; `master` as new.
#[must_use]
pub fn at_least(version: &str, major: u32, minor: u32) -> bool {
    if version == "master" {
        return true;
    }
    let v = version.rsplit('-').next().unwrap_or(version);
    let mut parts = v.split('.');
    let num = |p: Option<&str>| -> Option<u32> {
        let d: String = p?.chars().take_while(char::is_ascii_digit).collect();
        d.parse().ok()
    };
    match (num(parts.next()), num(parts.next())) {
        (Some(a), Some(b)) => (a, b) >= (major, minor),
        (Some(a), None) => a > major,
        _ => false,
    }
}

/// Quote one argument for a tmux command line.
///
/// Single quotes, with `'` written as `'\''`, as in sh. tmux expands
/// nothing inside single quotes. Line breaks would end the command, so they
/// become spaces.
#[must_use]
pub fn quote(arg: &str) -> String {
    let clean: String = arg
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    format!("'{}'", clean.replace('\'', r"'\''"))
}

/// How a layout cell is divided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutKind {
    /// A pane.
    Pane(PaneId),
    /// Children side by side, left to right (`{…}`).
    Columns(Vec<Layout>),
    /// Children stacked, top to bottom (`[…]`).
    Rows(Vec<Layout>),
}

/// A cell of a window layout, in character cells. Between neighbouring
/// cells tmux leaves one cell for the border.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// Width.
    pub cols: u16,
    /// Height.
    pub rows: u16,
    /// Left edge.
    pub x: u16,
    /// Top edge.
    pub y: u16,
    /// Pane or split.
    pub kind: LayoutKind,
}

impl Layout {
    /// Parse a layout string such as
    /// `6b8b,100x30,0,0{50x30,0,0,0,49x30,51,0,1}`. The leading checksum is
    /// optional and not checked.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        // The checksum is four hex digits and a comma.
        let body = match s.split_once(',') {
            Some((sum, rest)) if sum.len() == 4 && !sum.contains('x') => rest,
            _ => s,
        };
        let mut p = LayoutParser {
            s: body.as_bytes(),
            i: 0,
            depth: 0,
        };
        let layout = p.cell()?;
        (p.i == p.s.len()).then_some(layout)
    }

    /// The panes in this layout, in order.
    #[must_use]
    pub fn panes(&self) -> Vec<PaneId> {
        let mut out = Vec::new();
        self.collect(&mut |l| {
            if let LayoutKind::Pane(p) = l.kind {
                out.push(p);
            }
        });
        out
    }

    /// The cell of `pane`, if it is in this layout.
    #[must_use]
    pub fn find(&self, pane: PaneId) -> Option<&Layout> {
        match &self.kind {
            LayoutKind::Pane(p) => (*p == pane).then_some(self),
            LayoutKind::Columns(c) | LayoutKind::Rows(c) => c.iter().find_map(|l| l.find(pane)),
        }
    }

    fn collect(&self, f: &mut impl FnMut(&Layout)) {
        f(self);
        if let LayoutKind::Columns(c) | LayoutKind::Rows(c) = &self.kind {
            for l in c {
                l.collect(f);
            }
        }
    }
}

struct LayoutParser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl LayoutParser<'_> {
    fn num(&mut self) -> Option<u16> {
        let start = self.i;
        while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
            self.i += 1;
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .parse()
            .ok()
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        (self.s.get(self.i) == Some(&c)).then(|| self.i += 1)
    }

    fn cell(&mut self) -> Option<Layout> {
        self.depth += 1;
        if self.depth > 64 {
            return None;
        }
        let cols = self.num()?;
        self.eat(b'x')?;
        let rows = self.num()?;
        self.eat(b',')?;
        let x = self.num()?;
        self.eat(b',')?;
        let y = self.num()?;
        let kind = match self.s.get(self.i) {
            Some(b',') => {
                self.i += 1;
                LayoutKind::Pane(PaneId(u32::from(self.num()?)))
            }
            Some(&open @ (b'{' | b'[')) => {
                self.i += 1;
                let close = if open == b'{' { b'}' } else { b']' };
                let mut children = vec![self.cell()?];
                while self.eat(b',').is_some() {
                    children.push(self.cell()?);
                }
                self.eat(close)?;
                if open == b'{' {
                    LayoutKind::Columns(children)
                } else {
                    LayoutKind::Rows(children)
                }
            }
            _ => return None,
        };
        self.depth -= 1;
        Some(Layout {
            cols,
            rows,
            x,
            y,
            kind,
        })
    }
}

/// A notification line from tmux.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notification {
    /// Output of a pane (already decoded).
    Output {
        /// The pane.
        pane: PaneId,
        /// Raw terminal bytes.
        data: Vec<u8>,
    },
    /// A window's layout changed.
    LayoutChange {
        /// The window.
        window: WindowId,
        /// The new layout.
        layout: Layout,
    },
    /// A window was added to the session.
    WindowAdd(WindowId),
    /// A window was closed.
    WindowClose(WindowId),
    /// A window was renamed (name sanitised).
    WindowRenamed {
        /// The window.
        window: WindowId,
        /// New name.
        name: String,
    },
    /// The active pane of a window changed.
    WindowPaneChanged {
        /// The window.
        window: WindowId,
        /// Its active pane.
        pane: PaneId,
    },
    /// This client is now attached to another session.
    SessionChanged {
        /// The session.
        session: SessionId,
        /// Its name (sanitised).
        name: String,
    },
    /// The current session was renamed.
    SessionRenamed(String),
    /// A session's active window changed.
    SessionWindowChanged {
        /// The session.
        session: SessionId,
        /// Its active window.
        window: WindowId,
    },
    /// A pane entered or left a mode (copy mode, …).
    PaneModeChanged(PaneId),
    /// A `display-message` message (sanitised).
    Message(String),
    /// A configuration file error (sanitised).
    ConfigError(String),
    /// tmux is ending control mode.
    Exit(Option<String>),
    /// A `refresh-client -B` subscription's value changed.
    SubscriptionChanged {
        /// The subscription's name.
        name: String,
        /// Its new value (sanitised).
        value: String,
    },
    /// Any other notification, by name (`%sessions-changed`, …).
    Other(String),
}

fn text(b: &[u8]) -> String {
    sanitize::single_line(&String::from_utf8_lossy(b))
}

impl Notification {
    /// Parse a notification line (starting with `%`). `None` if it is
    /// malformed.
    #[must_use]
    pub fn parse(line: &[u8]) -> Option<Self> {
        let (name, rest) = match line.iter().position(|&b| b == b' ') {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => (line, &[][..]),
        };
        let name = std::str::from_utf8(name).ok()?;
        // The first argument, and what follows it.
        let split = |b: &[u8]| -> (String, Vec<u8>) {
            match b.iter().position(|&c| c == b' ') {
                Some(i) => (
                    String::from_utf8_lossy(&b[..i]).into_owned(),
                    b[i + 1..].to_vec(),
                ),
                None => (String::from_utf8_lossy(b).into_owned(), Vec::new()),
            }
        };
        let (first, after) = split(rest);
        Some(match name {
            "%output" => Notification::Output {
                pane: PaneId::parse(&first)?,
                data: decode_output(&after),
            },
            "%extended-output" => {
                // %extended-output %p age ... : value
                let colon = after.windows(3).position(|w| w == b" : ").map(|i| i + 3);
                let colon = match colon {
                    Some(i) => i,
                    None if after.starts_with(b": ") => 2,
                    None => return None,
                };
                Notification::Output {
                    pane: PaneId::parse(&first)?,
                    data: decode_output(&after[colon..]),
                }
            }
            "%layout-change" => {
                let (layout, _) = split(&after);
                Notification::LayoutChange {
                    window: WindowId::parse(&first)?,
                    layout: Layout::parse(&layout)?,
                }
            }
            "%window-add" => Notification::WindowAdd(WindowId::parse(&first)?),
            // tmux (3.4 at least) reports a window of the attached session
            // that closed because its last pane exited as unlinked: it is
            // taken out of the session before the notice goes out. A window
            // the controller does not know is ignored, so both are a close.
            "%window-close" | "%unlinked-window-close" => {
                Notification::WindowClose(WindowId::parse(&first)?)
            }
            "%window-renamed" => Notification::WindowRenamed {
                window: WindowId::parse(&first)?,
                name: text(&after),
            },
            "%window-pane-changed" => Notification::WindowPaneChanged {
                window: WindowId::parse(&first)?,
                pane: PaneId::parse(String::from_utf8_lossy(&after).trim())?,
            },
            "%session-changed" => Notification::SessionChanged {
                session: SessionId::parse(&first)?,
                name: text(&after),
            },
            "%session-renamed" => Notification::SessionRenamed(text(rest)),
            "%session-window-changed" => Notification::SessionWindowChanged {
                session: SessionId::parse(&first)?,
                window: WindowId::parse(String::from_utf8_lossy(&after).trim())?,
            },
            "%pane-mode-changed" => Notification::PaneModeChanged(PaneId::parse(&first)?),
            "%message" => Notification::Message(text(rest)),
            "%config-error" => Notification::ConfigError(text(rest)),
            "%exit" => Notification::Exit((!rest.is_empty()).then(|| text(rest))),
            "%subscription-changed" => {
                // name $session @window index %pane ... : value
                let colon = after.windows(3).position(|w| w == b" : ")?;
                Notification::SubscriptionChanged {
                    name: first,
                    value: text(&after[colon + 3..]),
                }
            }
            other => Notification::Other(text(other.as_bytes())),
        })
    }
}

/// The reply to one command: the lines between `%begin` and `%end` (or
/// `%error`). Lines are raw bytes, without the line ending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// tmux's command number.
    pub number: u64,
    /// `%end` (`true`) or `%error`.
    pub ok: bool,
    /// The command came from this client (flags 1). The reply to the
    /// command tmux was started with has flags 0.
    pub ours: bool,
    /// Output lines.
    pub lines: Vec<Vec<u8>>,
}

/// One parsed unit of control-mode output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// A notification.
    Notification(Notification),
    /// A command reply.
    Reply(Reply),
}

/// A piece of a shell channel's output, as split by [`Demux`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Ordinary terminal output.
    Terminal(Vec<u8>),
    /// Control mode started (`tmux -CC` ran).
    ControlStart,
    /// A control-mode item.
    Control(Item),
    /// Control mode ended; what follows is terminal output again.
    ControlEnd,
}

struct Block {
    guard: Vec<u8>,
    number: u64,
    ours: bool,
    lines: Vec<Vec<u8>>,
}

/// Splits a shell channel's output into terminal bytes and control mode.
#[derive(Default)]
pub struct Demux {
    control: bool,
    /// Terminal mode: a possible start of [`START`] held back. Control
    /// mode: the unfinished line.
    pending: Vec<u8>,
    block: Option<Block>,
    overlong: bool,
}

impl fmt::Debug for Demux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Demux")
            .field("control", &self.control)
            .finish_non_exhaustive()
    }
}

impl Demux {
    /// A demux in terminal mode.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A demux already in control mode, for a channel that runs
    /// `tmux -CC …` directly. The `ESC P 1000 p` that tmux sends first is
    /// accepted and skipped.
    #[must_use]
    pub fn control() -> Self {
        Self {
            control: true,
            ..Self::default()
        }
    }

    /// In control mode now.
    #[must_use]
    pub fn in_control(&self) -> bool {
        self.control
    }

    /// Split `data`.
    pub fn feed(&mut self, data: &[u8]) -> Vec<Segment> {
        let mut out = Vec::new();
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(data);
        let mut i = 0;
        while i < buf.len() {
            if self.control {
                // A line at a time.
                let Some(nl) = buf[i..].iter().position(|&b| b == b'\n') else {
                    // ST outside a block ends control mode, without a newline.
                    if self.block.is_none() && buf[i..].starts_with(b"\x1b\\") {
                        self.control = false;
                        out.push(Segment::ControlEnd);
                        i += 2;
                        continue;
                    }
                    if buf.len() - i > MAX_LINE {
                        self.overlong = true;
                        i = buf.len();
                    }
                    break;
                };
                let mut line = &buf[i..i + nl];
                i += nl + 1;
                if std::mem::take(&mut self.overlong) {
                    continue;
                }
                if line.last() == Some(&b'\r') {
                    line = &line[..line.len() - 1];
                }
                if let Some(rest) = line.strip_prefix(START) {
                    line = rest;
                }
                if self.block.is_none() && line.starts_with(b"\x1b\\") {
                    // Not expected (ST comes without a newline), but
                    // harmless: end here and pass the rest of the line on.
                    self.control = false;
                    out.push(Segment::ControlEnd);
                    let mut rest = line[2..].to_vec();
                    rest.extend_from_slice(b"\r\n");
                    out.push(Segment::Terminal(rest));
                    continue;
                }
                if let Some(item) = self.line(line) {
                    out.push(Segment::Control(item));
                }
            } else {
                let rest = &buf[i..];
                if let Some(p) = find(rest, START) {
                    if p > 0 {
                        out.push(Segment::Terminal(rest[..p].to_vec()));
                    }
                    out.push(Segment::ControlStart);
                    self.control = true;
                    self.block = None;
                    i += p + START.len();
                    continue;
                }
                // Hold back a tail that could be the start of START.
                let keep = (1..START.len())
                    .rev()
                    .find(|&k| rest.len() >= k && START.starts_with(&rest[rest.len() - k..]))
                    .unwrap_or(0);
                if rest.len() > keep {
                    out.push(Segment::Terminal(rest[..rest.len() - keep].to_vec()));
                }
                self.pending = rest[rest.len() - keep..].to_vec();
                return out;
            }
        }
        self.pending = buf[i..].to_vec();
        out
    }

    fn line(&mut self, line: &[u8]) -> Option<Item> {
        if let Some(block) = &mut self.block {
            let end = line.strip_prefix(b"%end ").map(|g| (true, g));
            let err = line.strip_prefix(b"%error ").map(|g| (false, g));
            if let Some((ok, guard)) = end.or(err)
                && guard == block.guard.as_slice()
            {
                let block = self.block.take()?;
                return Some(Item::Reply(Reply {
                    number: block.number,
                    ok,
                    ours: block.ours,
                    lines: block.lines,
                }));
            }
            if block.lines.len() < 1_000_000 {
                block.lines.push(line.to_vec());
            }
            return None;
        }
        if let Some(guard) = line.strip_prefix(b"%begin ") {
            let fields: Vec<&[u8]> = guard.split(|&b| b == b' ').collect();
            let num = |b: &[u8]| std::str::from_utf8(b).ok()?.parse::<u64>().ok();
            let number = fields.get(1).and_then(|b| num(b)).unwrap_or(0);
            let flags = fields.get(2).and_then(|b| num(b)).unwrap_or(0);
            self.block = Some(Block {
                guard: guard.to_vec(),
                number,
                ours: flags & 1 == 1,
                lines: Vec::new(),
            });
            return None;
        }
        if line.starts_with(b"%") {
            return Notification::parse(line).map(Item::Notification);
        }
        None
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// A tmux window as the controller knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// Id.
    pub id: WindowId,
    /// Index in the session (the number tmux shows).
    pub index: u32,
    /// Name (sanitised).
    pub name: String,
    /// The name was given (`rename-window`, here or by another client),
    /// not tmux's automatic one after the program running
    /// (`automatic-rename`).
    pub named: bool,
    /// The coding agent the window was started for ([`AGENT_OPTION`]).
    pub agent: Option<String>,
    /// The git worktree the agent works in, as [`WORKTREE_OPTION`] holds
    /// it (`<branch> <folder>`, read only by the UI); `None` without one.
    pub worktree: Option<String>,
    /// Layout, once known.
    pub layout: Option<Layout>,
    /// Active pane, once known.
    pub active_pane: Option<PaneId>,
}

/// What changed, for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// Attached to a session (also after switching sessions). Any windows
    /// shown before are gone; new [`Event::WindowAdded`]s follow.
    Attached {
        /// The session name.
        session: String,
    },
    /// The tmux server, right after attaching.
    Server {
        /// tmux's version (`3.4`, `next-3.5`, …), sanitised.
        version: String,
        /// The server's socket path, to reattach to the same server
        /// (`tmux -S <path> -CC attach -t <session>`), sanitised.
        socket: String,
    },
    /// A window appeared. Its layout follows as [`Event::Layout`].
    WindowAdded(Window),
    /// A window was renamed. Comes again once tmux has said whether the
    /// name was given or is its automatic one.
    WindowRenamed {
        /// The window.
        window: WindowId,
        /// New name.
        name: String,
        /// The name was given ([`Window::named`]).
        named: bool,
    },
    /// A window closed (with all its panes).
    WindowClosed(WindowId),
    /// A window's layout changed: panes added, removed or resized.
    Layout {
        /// The window.
        window: WindowId,
        /// Its layout.
        layout: Layout,
    },
    /// The session's active window changed.
    ActiveWindow(WindowId),
    /// A window's active pane changed.
    ActivePane {
        /// The window.
        window: WindowId,
        /// The pane.
        pane: PaneId,
    },
    /// The current contents of a pane, as terminal bytes to feed into a
    /// fresh terminal of the pane's size: scrollback, screen, cursor and
    /// modes. Sent for panes that existed before attaching (before any
    /// [`Event::PaneOutput`] for them) and again after a pane is resized,
    /// to replace the old terminal.
    PaneSnapshot {
        /// The pane.
        pane: PaneId,
        /// Terminal bytes.
        data: Vec<u8>,
    },
    /// Output of a pane.
    PaneOutput {
        /// The pane.
        pane: PaneId,
        /// Terminal bytes.
        data: Vec<u8>,
    },
    /// A command failed (message sanitised).
    CommandFailed {
        /// What was asked.
        command: String,
        /// tmux's error message.
        message: String,
    },
    /// A message for the user (`display-message`, config errors).
    Message(String),
    /// The server's sessions, for picking one ([`Controller::list_sessions`]),
    /// sanitised, in tmux's order.
    Sessions(Vec<String>),
    /// The session's key settings ([`Controller::read_keys`]): tmux's
    /// expansion of [`KEYS_FORMAT`], sanitised to one line.
    Keys(String),
    /// Other clients were detached from the session
    /// ([`Controller::detach_others`]): how many.
    DetachedOthers(usize),
    /// A window turned out to be a coding agent's ([`Window::agent`]):
    /// one [`Controller::start_agent`] started, once it is marked.
    WindowAgent {
        /// The window.
        window: WindowId,
        /// The agent's name.
        agent: String,
    },
    /// The window [`Controller::new_window_for`] (or
    /// [`Controller::start_agent`]) asked for exists; its
    /// [`Event::WindowAdded`] comes too (before or after).
    WindowCreated {
        /// What the caller passed, to know where to put it.
        token: u64,
        /// The new window.
        window: WindowId,
    },
    /// A session option FeroShell and FeroSSH keep their layout in
    /// ([`saved::OPTION`], [`saved::MODE_OPTION`]): read on attaching,
    /// before the session's windows are listed, and again whenever another
    /// client writes the layout. `None` when unset.
    SessionOption {
        /// The option (`@ferossh-layout`).
        name: String,
        /// Its value (sanitised).
        value: Option<String>,
    },
    /// tmux did not let an account in ([`Controller::open_share`]).
    ShareRefused {
        /// The account.
        account: String,
        /// tmux's reason (sanitised).
        message: String,
    },
    /// Stop sharing is done ([`Controller::stop_sharing`]).
    Unshared(share::Unshared),
    /// Control mode ended (detached, session killed, server exited).
    Exit {
        /// tmux's reason, if it gave one.
        reason: Option<String>,
    },
}

/// What a sent command's reply is for.
#[derive(Debug)]
enum Expect {
    /// Nothing to do with the reply (errors are reported).
    Plain(String),
    /// `list-windows` with [`WINDOW_FORMAT`].
    Windows,
    /// `display` with [`SERVER_FORMAT`].
    Server,
    /// `display -t @w` with [`WINDOW_FORMAT`], for a window added later.
    Window,
    /// `display -t @w` with [`NAME_FORMAT`], for a renamed window.
    WindowName(WindowId),
    /// `display -p '#{pane_current_path}'` for [`Controller::start_agent`]:
    /// then the agent's window.
    AgentCwd(AgentStart),
    /// `new-window -P -F '#{window_id} #{pane_id}'` for
    /// [`Controller::start_agent`]: then mark it and type the command.
    AgentWindow(AgentStart),
    /// Snapshot part 1: the history, wrapped lines joined.
    CaptureHistory(PaneId),
    /// Snapshot part 2: the screen, wrapped lines joined.
    CaptureJoined(PaneId),
    /// Snapshot part 3: the screen as tmux shows it, row by row.
    Capture(PaneId),
    /// Snapshot part 4: the saved normal screen (alternate screen active).
    CaptureSaved(PaneId),
    /// Snapshot part 5: cursor and modes ([`PANE_FORMAT`]).
    PaneState(PaneId),
    /// `list-sessions -F '#{session_name}'`.
    Sessions,
    /// `new-session -d -P -F '#{session_name}'`: switch to it.
    NewSession,
    /// `display -p '#{client_name}'`: this client, then the others of
    /// the session.
    OwnClient,
    /// `list-clients` of the session; this client's name.
    Clients(String),
    /// `new-window -d -P -F '#{window_id}'` for [`Controller::new_window_for`].
    NewWindow(u64),
    /// `display -p '#{pane_current_path}'` for
    /// [`Controller::new_window_beside`]: then the window.
    PaneCwd(u64, Option<String>),
    /// `show-options -v -q` of this session option.
    SessionOption(String),
    /// `display -p` with [`KEYS_FORMAT`].
    Keys,
    /// Nothing to do with the reply, not even an error (for commands
    /// older tmux may not know).
    Quiet,
    /// `server-access -r|-w` for this account.
    ShareAdd(String),
    /// `server-access -l`, to take everyone else off.
    ShareList,
    /// `server-access -l` again, to check they are off.
    ShareCheck,
    /// `list-clients` of the session with `#{client_readonly}`.
    Watchers,
    /// `detach-client` of a read-only client.
    WatcherOff,
}

/// A coding agent being started ([`Controller::start_agent`]).
#[derive(Debug)]
struct AgentStart {
    token: u64,
    command: String,
    fallback: Option<String>,
    /// [`WORKTREE_OPTION`]'s value for its window.
    worktree: Option<String>,
}

/// Stop sharing, as its replies come in.
#[derive(Debug, Default)]
struct Unsharing {
    access: Option<share::Access>,
    listed: Option<bool>,
    detaching: usize,
    detached: usize,
    missed: usize,
    owner: String,
}

const SERVER_FORMAT: &str = "#{version} #{socket_path}";

/// The session's key settings, as [`Controller::read_keys`] asks for them:
/// `prefix`, `prefix2`, `base-index` and `repeat-time` (`C-b None 0 500`).
pub const KEYS_FORMAT: &str = "#{prefix} #{prefix2} #{base-index} #{repeat-time}";

const WINDOW_FORMAT: &str = "#{window_id} #{window_index} #{window_active} #{window_layout} \
     #{automatic-rename} #{@ferossh-agent} #{q:@ferossh-worktree} #{window_name}";

/// Whether a window's name is tmux's automatic one, and the name.
const NAME_FORMAT: &str = "#{automatic-rename} #{window_name}";

/// The window option that marks a coding agent's window, holding the
/// agent's name ([`agent_name`]). FeroSSH's name for it, so either
/// recognises the other's agents, after a reconnect or from another PC.
pub const AGENT_OPTION: &str = "@ferossh-agent";

/// The first word of `text` as tmux's `q:` writes it (a backslash before
/// each space and other character a shell reads), unescaped, and what
/// follows the space after it.
fn unescape_word(text: &str) -> (String, &str) {
    let mut word = String::new();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                if let Some((_, next)) = chars.next() {
                    word.push(next);
                }
            }
            ' ' => return (word, &text[i + 1..]),
            c => word.push(c),
        }
    }
    (word, "")
}

/// The window option that holds the git worktree an agent works in
/// (FeroSSH's: `<branch> <folder>`), so it is known on any later attach,
/// from any PC.
pub const WORKTREE_OPTION: &str = "@ferossh-worktree";

/// The short name a coding agent's window is known by: the program of its
/// command line (`claude` for `claude --resume`, `aider` for
/// `/opt/bin/aider`, `codex` for `FOO=1 codex`), letters, digits, `.`, `_`
/// and `-` only, at most 32 (as FeroSSH).
#[must_use]
pub fn agent_name(command: &str) -> String {
    let program = command
        .split_whitespace()
        .find(|w| !w.contains('='))
        .unwrap_or("agent");
    let program = program.rsplit('/').next().unwrap_or(program);
    let name: String = program
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(32)
        .collect();
    if name.is_empty() {
        "agent".to_owned()
    } else {
        name
    }
}

const PANE_FORMAT: &str = "#{cursor_x} #{cursor_y} #{alternate_on} #{cursor_flag} \
     #{insert_flag} #{keypad_cursor_flag} #{keypad_flag} #{mouse_standard_flag} \
     #{mouse_button_flag} #{mouse_any_flag} #{mouse_sgr_flag} #{wrap_flag} \
     #{scroll_region_upper} #{scroll_region_lower} #{pane_height} #{history_size}";

#[derive(Default)]
struct Snapshot {
    /// The history, lines that only wrapped joined (`-J`).
    history: Vec<Vec<u8>>,
    /// The screen, joined the same way: written into a terminal as wide
    /// as the pane, they wrap again into tmux's rows, now marked as
    /// wrapped (so they copy as one line and can be unwrapped).
    joined: Vec<Vec<u8>>,
    /// The screen row by row (the alternate screen's, while it is on:
    /// joining could miscount its rows).
    screen: Vec<Vec<u8>>,
    saved: Vec<Vec<u8>>,
}

/// Split direction for [`Controller::split`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split {
    /// New pane to the right.
    Right,
    /// New pane below.
    Down,
}

/// Tracks a control-mode session and writes its commands.
pub struct Controller {
    outbox: Vec<u8>,
    expect: VecDeque<Expect>,
    windows: BTreeMap<WindowId, Window>,
    attached: bool,
    /// Panes being snapshotted.
    snapshots: HashMap<PaneId, Snapshot>,
    /// Panes whose output goes straight to the UI.
    live: HashSet<PaneId>,
    /// Output of panes not described yet.
    early: HashMap<PaneId, Vec<u8>>,
    history: u32,
    size: (u16, u16),
    /// The attached session's name.
    session: String,
    /// Sizes given to single windows ([`Controller::resize_window`]),
    /// sent again on every attach.
    window_sizes: BTreeMap<WindowId, (u16, u16)>,
    /// Agents' windows [`Controller::start_agent`] marked, for their
    /// window list line asked before the mark was set.
    agent_marks: BTreeMap<WindowId, String>,
    /// [`WORKTREE_OPTION`]s set here, as `agent_marks`.
    worktree_marks: BTreeMap<WindowId, String>,
    /// tmux's version and socket path, once known ([`Event::Server`]).
    server: Option<(String, String)>,
    /// Stop sharing under way.
    unsharing: Option<Unsharing>,
}

impl fmt::Debug for Controller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Controller")
            .field("windows", &self.windows.len())
            .field("waiting", &self.expect.len())
            .finish_non_exhaustive()
    }
}

impl Controller {
    /// A controller for a client of `cols` × `rows` cells, fetching up to
    /// `history` lines of scrollback per pane when attaching.
    ///
    /// Nothing is sent before tmux reports the attached session: if tmux
    /// fails to attach and exits, commands written meanwhile would reach
    /// the shell instead.
    #[must_use]
    pub fn new(cols: u16, rows: u16, history: u32) -> Self {
        Self {
            outbox: Vec::new(),
            expect: VecDeque::new(),
            windows: BTreeMap::new(),
            attached: false,
            snapshots: HashMap::new(),
            live: HashSet::new(),
            early: HashMap::new(),
            history,
            size: (cols.max(2), rows.max(2)),
            session: String::new(),
            window_sizes: BTreeMap::new(),
            agent_marks: BTreeMap::new(),
            worktree_marks: BTreeMap::new(),
            server: None,
            unsharing: None,
        }
    }

    /// The server's socket path, once tmux said it ([`Event::Server`]).
    #[must_use]
    pub fn socket(&self) -> Option<&str> {
        self.server.as_ref().map(|(_, s)| s.as_str())
    }

    /// Session > tmux > Share this session, for other accounts, once
    /// attached to this account's shared server ([`share::share_line`])
    /// and its version is known: lets `accounts` connect, read-only
    /// unless `can_type`, and opens the socket (tmux turns away every
    /// account not on its list). Refuses, leaving the session private,
    /// when the server is not the shared one or tmux cannot keep the
    /// promise. On success, the socket path. Accounts tmux does not let
    /// in come back as [`Event::ShareRefused`].
    ///
    /// # Errors
    ///
    /// Why the session stays private.
    pub fn open_share(
        &mut self,
        accounts: &[String],
        can_type: bool,
    ) -> Result<String, share::Refused> {
        let Some((version, socket)) = self.server.clone() else {
            return Err(share::Refused::NotShareServer);
        };
        if !share::is_share_socket(&socket) {
            return Err(share::Refused::NotShareServer);
        }
        let (major, minor) = share::ACCESS_LIST_VERSION;
        if !at_least(&version, major, minor) {
            return Err(share::Refused::NoAccessList(version));
        }
        let (major, minor) = share::READ_ONLY_VERSION;
        let release = version.starts_with(|c: char| c.is_ascii_digit());
        if !can_type && !(release && at_least(&version, major, minor)) {
            return Err(share::Refused::NotReadOnly(version));
        }
        let accounts: Vec<String> = accounts
            .iter()
            .filter_map(|a| share::account_name(a))
            .collect();
        if accounts.is_empty() {
            return Err(share::Refused::NoAccounts);
        }
        let access = if can_type { "-w" } else { "-r" };
        for account in accounts {
            // One command adds the account with its mode (-a would let it
            // in writable first, until the mode followed).
            self.command(
                &format!("server-access {access} {}", quote(&account)),
                Expect::ShareAdd(account.clone()),
            );
        }
        self.command(
            &format!("run-shell {}", quote(&format!("chmod 666 {socket}"))),
            Expect::Quiet,
        );
        Ok(socket)
    }

    /// Session > tmux > Stop sharing: takes every other account off the
    /// server's access list (which detaches them), makes its socket
    /// private again, and detaches the session's read-only clients.
    /// [`Event::Unshared`] says how it went. `false` (nothing sent) when
    /// not attached or a Stop sharing is still under way.
    pub fn stop_sharing(&mut self) -> bool {
        if !self.attached || self.unsharing.is_some() {
            return false;
        }
        let mut u = Unsharing::default();
        match self
            .server
            .as_ref()
            .map(|(_, s)| (share::share_owner(s), s.clone()))
        {
            Some((Some(owner), socket)) => {
                u.owner = owner;
                // tmux does not say whether a shell command worked; who
                // may connect is what it enforces, and that is checked.
                self.command(
                    &format!("run-shell {}", quote(&format!("chmod 600 {socket}"))),
                    Expect::Quiet,
                );
                self.command("server-access -l", Expect::ShareList);
            }
            Some((None, _)) => u.access = Some(share::Access::Private),
            None => u.access = Some(share::Access::Unknown),
        }
        self.unsharing = Some(u);
        let line = format!(
            "list-clients -t {} -F '#{{client_name}} #{{client_readonly}}'",
            quote(&format!("={}", self.session))
        );
        self.command(&line, Expect::Watchers);
        true
    }

    /// Stop sharing is done once access and watchers both are.
    fn unshare_done(&mut self, out: &mut Vec<Event>) {
        let done = matches!(
            &self.unsharing,
            Some(Unsharing {
                access: Some(_),
                listed: Some(_),
                detaching: 0,
                ..
            })
        );
        if done && let Some(u) = self.unsharing.take() {
            out.push(Event::Unshared(share::Unshared {
                access: u.access.unwrap_or(share::Access::Unknown),
                listed: u.listed.unwrap_or(false),
                detached: u.detached,
                missed: u.missed,
            }));
        }
    }

    /// Bytes to send to tmux (commands, one per line). Empties the outbox.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outbox)
    }

    /// The windows, by id.
    #[must_use]
    pub fn windows(&self) -> &BTreeMap<WindowId, Window> {
        &self.windows
    }

    /// The window holding `pane`.
    #[must_use]
    pub fn window_of(&self, pane: PaneId) -> Option<WindowId> {
        self.windows
            .values()
            .find(|w| w.layout.as_ref().is_some_and(|l| l.find(pane).is_some()))
            .map(|w| w.id)
    }

    fn command(&mut self, line: &str, expect: Expect) {
        self.outbox.extend_from_slice(line.as_bytes());
        self.outbox.push(b'\n');
        self.expect.push_back(expect);
    }

    fn plain(&mut self, line: String) {
        let e = Expect::Plain(line.clone());
        self.command(&line, e);
    }

    /// Type `bytes` into `pane`.
    pub fn send_keys(&mut self, pane: PaneId, bytes: &[u8]) {
        for chunk in bytes.chunks(KEYS_PER_COMMAND) {
            let mut line = format!("send-keys -t {pane} -H");
            for b in chunk {
                line.push_str(&format!(" {b:02x}"));
            }
            self.command(&line, Expect::Plain(format!("send-keys -t {pane}")));
        }
    }

    /// Press a key in `pane` by its tmux name (`Up`, `C-Left`, `S-F5`,
    /// `PPage`, `BTab`, …). tmux encodes it for the program in the pane
    /// (its terminal type and modes), which raw bytes cannot do: inside
    /// tmux, Home is `ESC [1~`, not xterm's `ESC O H`. Names with
    /// characters other than letters, digits and `-` are refused (returns
    /// `false`).
    pub fn send_key(&mut self, pane: PaneId, name: &str) -> bool {
        let valid = !name.is_empty()
            && name.len() <= 32
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if valid {
            self.command(
                &format!("send-keys -t {pane} {name}"),
                Expect::Plain(format!("send-keys -t {pane} {name}")),
            );
        }
        valid
    }

    /// Set the client size: the area the windows are drawn in. Sent once
    /// attached.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.size = (cols.max(2), rows.max(2));
        if self.attached {
            self.plain(format!("refresh-client -C {}x{}", self.size.0, self.size.1));
        }
    }

    /// Open a new window (it becomes active).
    pub fn new_window(&mut self) {
        self.plain("new-window".into());
    }

    /// Open a new window in the background, starting in `dir` if given;
    /// [`Event::WindowCreated`] answers with `token` and its id, so the
    /// caller knows which of the windows that appear is the one it asked
    /// for (another client may open windows meanwhile).
    pub fn new_window_for(&mut self, token: u64, dir: Option<&str>) {
        let mut line = String::from("new-window -d -P -F '#{window_id}'");
        if let Some(d) = dir.filter(|d| !d.is_empty()) {
            line.push_str(&format!(" -c {}", quote(d)));
        }
        self.command(&line, Expect::NewWindow(token));
    }

    /// Start coding agent `command` in a window of its own, named and
    /// marked ([`AGENT_OPTION`]) after it ([`agent_name`]), in the folder
    /// `pane`'s shell is in as tmux knows it (else `fallback`, else
    /// tmux's default). The command is typed at the window's shell, so the
    /// shell stays when the agent exits. The window comes back as
    /// [`Event::WindowCreated`] with `token`, then [`Event::WindowAgent`].
    pub fn start_agent(
        &mut self,
        token: u64,
        pane: Option<PaneId>,
        fallback: Option<&str>,
        command: &str,
    ) {
        let command = command.trim();
        if command.is_empty() || command.chars().any(char::is_control) {
            return;
        }
        let start = AgentStart {
            token,
            command: command.to_owned(),
            fallback: fallback.map(str::to_owned),
            worktree: None,
        };
        match pane {
            Some(p) => self.command(
                &format!("display -p -t {p} '#{{pane_current_path}}'"),
                Expect::AgentCwd(start),
            ),
            None => self.agent_window(start, None),
        }
    }

    /// [`Controller::start_agent`] in the git worktree in `dir` (a folder
    /// on the server), its window also marked with [`WORKTREE_OPTION`]
    /// set to `worktree` (no control characters).
    pub fn start_agent_in_worktree(
        &mut self,
        token: u64,
        dir: &str,
        worktree: &str,
        command: &str,
    ) {
        let command = command.trim();
        if command.is_empty()
            || command.chars().any(char::is_control)
            || dir.is_empty()
            || worktree.chars().any(char::is_control)
        {
            return;
        }
        let start = AgentStart {
            token,
            command: command.to_owned(),
            fallback: None,
            worktree: Some(worktree.to_owned()),
        };
        self.agent_window(start, Some(dir.to_owned()));
    }

    fn agent_window(&mut self, start: AgentStart, dir: Option<String>) {
        let mut line = format!(
            "new-window -d -P -F '#{{window_id}} #{{pane_id}}' -n {}",
            quote(&agent_name(&start.command))
        );
        if let Some(d) = dir
            .or_else(|| start.fallback.clone())
            .filter(|d| !d.is_empty())
        {
            // tmux expands formats in `-c`.
            line.push_str(&format!(" -c {}", quote(&d.replace('#', "##"))));
        }
        self.command(&line, Expect::AgentWindow(start));
    }

    /// [`Controller::new_window_for`] in the folder `pane`'s shell is in,
    /// as tmux knows it (`#{pane_current_path}`); `fallback` if tmux does
    /// not know it.
    pub fn new_window_beside(&mut self, token: u64, pane: PaneId, fallback: Option<&str>) {
        self.command(
            &format!("display -p -t {pane} '#{{pane_current_path}}'"),
            Expect::PaneCwd(token, fallback.map(str::to_owned)),
        );
    }

    /// Give `window` its own size, in this client, apart from the client
    /// size (`refresh-client -C @w:WxH`, tmux 3.3 and later): each window
    /// is then one native pane, sized as the UI lays it out. Remembered
    /// and sent again after attaching to a session.
    pub fn resize_window(&mut self, window: WindowId, cols: u16, rows: u16) {
        let size = (cols.max(2), rows.max(2));
        if self.window_sizes.insert(window, size) == Some(size) {
            return;
        }
        if self.attached {
            self.plain(format!("refresh-client -C {window}:{}x{}", size.0, size.1));
        }
    }

    /// Swap two windows' places in the session's window list.
    pub fn swap_windows(&mut self, a: WindowId, b: WindowId) {
        self.plain(format!("swap-window -d -s {a} -t {b}"));
    }

    /// Split `pane`.
    pub fn split(&mut self, pane: PaneId, direction: Split) {
        let flag = match direction {
            Split::Right => "-h",
            Split::Down => "-v",
        };
        self.plain(format!("split-window {flag} -t {pane}"));
    }

    /// Make `window` the active window.
    pub fn select_window(&mut self, window: WindowId) {
        self.plain(format!("select-window -t {window}"));
    }

    /// Make `pane` the active pane of its window.
    pub fn select_pane(&mut self, pane: PaneId) {
        self.plain(format!("select-pane -t {pane}"));
    }

    /// Close `pane` (its program gets SIGHUP).
    pub fn kill_pane(&mut self, pane: PaneId) {
        self.plain(format!("kill-pane -t {pane}"));
    }

    /// Set a user option (`@name`) of the session, quietly. Used for the
    /// layout FeroShell and FeroSSH share ([`saved`]).
    pub fn set_option(&mut self, name: &str, value: &str) {
        self.plain(format!("set-option -q {name} {}", quote(value)));
    }

    /// Close `window` and all its panes.
    pub fn kill_window(&mut self, window: WindowId) {
        self.plain(format!("kill-window -t {window}"));
    }

    /// Rename `window`; an empty name gives it back to tmux, which names
    /// it after its program again (`automatic-rename`).
    pub fn rename_window(&mut self, window: WindowId, name: &str) {
        let name = sanitize::single_line(name);
        if name.trim().is_empty() {
            self.plain(format!("set-option -w -t {window} automatic-rename on"));
        } else {
            self.plain(format!("rename-window -t {window} {}", quote(&name)));
        }
    }

    /// Resize `pane` to `cols` × `rows` (neighbours give or take).
    pub fn resize_pane(&mut self, pane: PaneId, cols: Option<u16>, rows: Option<u16>) {
        let mut line = format!("resize-pane -t {pane}");
        if let Some(c) = cols {
            line.push_str(&format!(" -x {c}"));
        }
        if let Some(r) = rows {
            line.push_str(&format!(" -y {r}"));
        }
        self.plain(line);
    }

    /// Ask for the server's sessions; [`Event::Sessions`] answers.
    pub fn list_sessions(&mut self) {
        self.command("list-sessions -F '#{session_name}'", Expect::Sessions);
    }

    /// Ask for the session's prefix keys, first window number and repeat
    /// time ([`Event::Keys`]), for an application that does tmux's window
    /// and pane keys itself: in control mode tmux never sees the prefix.
    pub fn read_keys(&mut self) {
        self.command(&format!("display -p {}", quote(KEYS_FORMAT)), Expect::Keys);
    }

    /// Attach this client to session `name` instead (exact name, never a
    /// prefix match).
    pub fn switch_session(&mut self, name: &str) {
        self.plain(format!("switch-client -t {}", quote(&format!("={name}"))));
    }

    /// Start a new session and switch to it.
    pub fn new_session(&mut self) {
        self.command("new-session -d -P -F '#{session_name}'", Expect::NewSession);
    }

    /// Detach every other client of the attached session (so that tmux
    /// sizes the windows to this one), not those of other sessions as
    /// `detach-client -a` would. [`Event::DetachedOthers`] answers.
    pub fn detach_others(&mut self) {
        if self.attached {
            self.command("display -p '#{client_name}'", Expect::OwnClient);
        }
    }

    /// Forget `pane`'s scrollback in tmux too (else a new capture, after
    /// a resize or attaching again, brings it back).
    pub fn clear_history(&mut self, pane: PaneId) {
        self.plain(format!("clear-history -t {pane}"));
    }

    /// Detach: tmux keeps the session running and ends control mode.
    pub fn detach(&mut self) {
        self.plain("detach-client".into());
    }

    /// Handle one item from [`Demux`].
    pub fn handle(&mut self, item: Item) -> Vec<Event> {
        let mut out = Vec::new();
        match item {
            Item::Reply(r) => self.reply(r, &mut out),
            Item::Notification(n) => self.notification(n, &mut out),
        }
        out
    }

    fn notification(&mut self, n: Notification, out: &mut Vec<Event>) {
        match n {
            Notification::Output { pane, data } => {
                if self.live.contains(&pane) {
                    out.push(Event::PaneOutput { pane, data });
                } else {
                    let buf = self.early.entry(pane).or_default();
                    if buf.len() + data.len() <= MAX_BUFFERED {
                        buf.extend_from_slice(&data);
                    }
                }
            }
            Notification::SessionChanged { name, .. } => {
                self.session.clone_from(&name);
                for id in std::mem::take(&mut self.windows).into_keys() {
                    out.push(Event::WindowClosed(id));
                }
                self.live.clear();
                self.early.clear();
                self.snapshots.clear();
                if !self.attached {
                    self.attached = true;
                    self.plain(format!("refresh-client -C {}x{}", self.size.0, self.size.1));
                    let sizes: Vec<_> = self.window_sizes.iter().map(|(w, s)| (*w, *s)).collect();
                    for (w, (c, r)) in sizes {
                        self.plain(format!("refresh-client -C {w}:{c}x{r}"));
                    }
                    self.command(
                        &format!("display -p {}", quote(SERVER_FORMAT)),
                        Expect::Server,
                    );
                    // Follow the layout other clients write (tmux 3.2 and
                    // later; it follows a session switch by itself).
                    let follow = format!("{LAYOUT_SUBSCRIPTION}::#{{{}}}", saved::OPTION);
                    self.command(
                        &format!("refresh-client -B {}", quote(&follow)),
                        Expect::Quiet,
                    );
                }
                out.push(Event::Attached { session: name });
                // Before the windows, so the saved layout is known when
                // they come.
                for option in [saved::MODE_OPTION, saved::OPTION] {
                    self.command(
                        &format!("show-options -v -q {option}"),
                        Expect::SessionOption(option.to_owned()),
                    );
                }
                self.command(
                    &format!("list-windows -F {}", quote(WINDOW_FORMAT)),
                    Expect::Windows,
                );
            }
            Notification::WindowAdd(id) => {
                // Before attaching, the window list covers it.
                if self.attached && !self.windows.contains_key(&id) {
                    self.command(
                        &format!("display -p -t {id} {}", quote(WINDOW_FORMAT)),
                        Expect::Window,
                    );
                }
            }
            Notification::WindowClose(id) => {
                self.window_sizes.remove(&id);
                self.agent_marks.remove(&id);
                self.worktree_marks.remove(&id);
                if let Some(w) = self.windows.remove(&id) {
                    for p in w.layout.map(|l| l.panes()).unwrap_or_default() {
                        self.live.remove(&p);
                        self.early.remove(&p);
                    }
                    out.push(Event::WindowClosed(id));
                }
            }
            Notification::WindowRenamed { window, name } => {
                if let Some(w) = self.windows.get_mut(&window) {
                    w.name.clone_from(&name);
                    let named = w.named;
                    out.push(Event::WindowRenamed {
                        window,
                        name,
                        named,
                    });
                    // Given or automatic: tmux does not say which.
                    self.command(
                        &format!("display -p -t {window} {}", quote(NAME_FORMAT)),
                        Expect::WindowName(window),
                    );
                }
            }
            Notification::LayoutChange { window, layout } => {
                if self.windows.contains_key(&window) {
                    self.set_layout(window, layout, false, out);
                }
            }
            Notification::WindowPaneChanged { window, pane } => {
                if let Some(w) = self.windows.get_mut(&window) {
                    w.active_pane = Some(pane);
                    out.push(Event::ActivePane { window, pane });
                }
            }
            Notification::SessionWindowChanged { window, .. } => {
                out.push(Event::ActiveWindow(window));
            }
            Notification::Message(m) | Notification::ConfigError(m) => {
                out.push(Event::Message(m));
            }
            Notification::Exit(reason) => out.push(Event::Exit { reason }),
            Notification::SubscriptionChanged { name, value } if name == LAYOUT_SUBSCRIPTION => {
                out.push(Event::SessionOption {
                    name: saved::OPTION.to_owned(),
                    value: (!value.is_empty()).then_some(value),
                });
            }
            _ => {}
        }
    }

    /// Record a layout. Panes new to the controller are either snapshotted
    /// (they existed before we attached) or live from the start (created
    /// since).
    fn set_layout(
        &mut self,
        window: WindowId,
        layout: Layout,
        existing: bool,
        out: &mut Vec<Event>,
    ) {
        let old_layout = self.windows.get(&window).and_then(|w| w.layout.clone());
        let old: HashSet<PaneId> = old_layout
            .as_ref()
            .map(|l| l.panes().into_iter().collect())
            .unwrap_or_default();
        let panes = layout.panes();
        if let Some(w) = self.windows.get_mut(&window) {
            w.layout = Some(layout.clone());
        }
        for p in &old {
            if !panes.contains(p) {
                self.live.remove(p);
                self.early.remove(p);
            }
        }
        for &p in &panes {
            // A resized pane is captured again: tmux reflows its own copy of
            // the screen and sends nothing, and a local reflow would differ.
            let resized = old_layout
                .as_ref()
                .and_then(|l| l.find(p))
                .zip(layout.find(p))
                .is_some_and(|(o, n)| (o.cols, o.rows) != (n.cols, n.rows));
            if resized && self.live.remove(&p) {
                self.request_snapshot(p);
                continue;
            }
            if old.contains(&p) || self.live.contains(&p) || self.snapshots.contains_key(&p) {
                continue;
            }
            if existing {
                self.request_snapshot(p);
            } else {
                self.live.insert(p);
                if let Some(data) = self.early.remove(&p)
                    && !data.is_empty()
                {
                    out.push(Event::PaneOutput { pane: p, data });
                }
            }
        }
        // The layout comes first, so the UI has a terminal for the output.
        let pos = out.len()
            - out
                .iter()
                .rev()
                .take_while(|e| matches!(e, Event::PaneOutput { .. }))
                .count();
        out.insert(pos, Event::Layout { window, layout });
    }

    fn request_snapshot(&mut self, pane: PaneId) {
        self.snapshots.insert(pane, Snapshot::default());
        // One line: tmux runs the three commands without reading pane
        // output in between, so they describe the same moment.
        let line = format!(
            "capture-pane -p -e -J -t {pane} -S -{} -E -1 ; capture-pane -p -e -J -t {pane} -S 0 ; \
             capture-pane -p -e -t {pane} -S 0 ; capture-pane -a -q -p -e -t {pane} ; \
             display -p -t {pane} {}",
            self.history.max(1),
            quote(PANE_FORMAT)
        );
        self.outbox.extend_from_slice(line.as_bytes());
        self.outbox.push(b'\n');
        self.expect.push_back(Expect::CaptureHistory(pane));
        self.expect.push_back(Expect::CaptureJoined(pane));
        self.expect.push_back(Expect::Capture(pane));
        self.expect.push_back(Expect::CaptureSaved(pane));
        self.expect.push_back(Expect::PaneState(pane));
    }

    fn window_line(&mut self, line: &[u8]) -> Option<(Window, Layout, bool)> {
        let s = String::from_utf8_lossy(line);
        let mut it = s.splitn(7, ' ');
        let id = WindowId::parse(it.next()?)?;
        let index = it.next()?.parse().ok()?;
        let active = it.next()? == "1";
        let layout = Layout::parse(it.next()?)?;
        let auto = it.next().unwrap_or("1") == "1";
        let agent = Some(it.next().unwrap_or(""))
            .filter(|a| !a.is_empty())
            .map(agent_name)
            .or_else(|| self.agent_marks.get(&id).cloned());
        // The worktree, its spaces and such escaped by tmux (`q:`), then
        // the name.
        let (worktree, name) = unescape_word(it.next().unwrap_or(""));
        let worktree = Some(worktree)
            .filter(|w| !w.is_empty() && !w.chars().any(char::is_control))
            .or_else(|| self.worktree_marks.get(&id).cloned());
        let name = sanitize::single_line(name);
        Some((
            Window {
                id,
                index,
                named: !auto && !name.is_empty(),
                agent,
                worktree,
                name,
                layout: None,
                active_pane: None,
            },
            layout,
            active,
        ))
    }

    fn add_window(&mut self, line: &[u8], existing: bool, out: &mut Vec<Event>) {
        let Some((w, layout, active)) = self.window_line(line) else {
            return;
        };
        let id = w.id;
        if self.windows.contains_key(&id) {
            return;
        }
        self.windows.insert(id, w.clone());
        out.push(Event::WindowAdded(w));
        self.set_layout(id, layout, existing, out);
        if active {
            out.push(Event::ActiveWindow(id));
        }
    }

    fn reply(&mut self, r: Reply, out: &mut Vec<Event>) {
        if !r.ours {
            return;
        }
        let Some(expect) = self.expect.pop_front() else {
            return;
        };
        match expect {
            Expect::Plain(command) => {
                if !r.ok {
                    out.push(Event::CommandFailed {
                        command,
                        message: r.lines.first().map(|l| text(l)).unwrap_or_default(),
                    });
                }
            }
            Expect::Server => {
                if let Some(line) = r.lines.first() {
                    let s = String::from_utf8_lossy(line);
                    let (version, socket) = s.split_once(' ').unwrap_or((&s, ""));
                    let version = sanitize::single_line(version);
                    let socket = sanitize::single_line(socket);
                    self.server = Some((version.clone(), socket.clone()));
                    out.push(Event::Server { version, socket });
                }
            }
            Expect::Quiet => {}
            Expect::ShareAdd(account) => {
                if !r.ok {
                    out.push(Event::ShareRefused {
                        account,
                        message: r.lines.first().map(|l| text(l)).unwrap_or_default(),
                    });
                }
            }
            Expect::ShareList => {
                if r.ok {
                    let owner = self
                        .unsharing
                        .as_ref()
                        .map(|u| u.owner.clone())
                        .unwrap_or_default();
                    for account in share::others_allowed(&owner, &r.lines) {
                        self.command(
                            &format!("server-access -d {}", quote(&account)),
                            Expect::Quiet,
                        );
                    }
                    self.command("server-access -l", Expect::ShareCheck);
                } else if let Some(u) = &mut self.unsharing {
                    u.access = Some(share::Access::Unlisted);
                    self.unshare_done(out);
                }
            }
            Expect::ShareCheck => {
                if let Some(u) = &mut self.unsharing {
                    u.access = Some(if r.ok {
                        let left = share::others_allowed(&u.owner, &r.lines);
                        if left.is_empty() {
                            share::Access::Stopped
                        } else {
                            share::Access::Left(left)
                        }
                    } else {
                        share::Access::Unlisted
                    });
                }
                self.unshare_done(out);
            }
            Expect::Watchers => {
                let mut n = 0;
                if r.ok {
                    for line in &r.lines {
                        let line = String::from_utf8_lossy(line);
                        if let Some(name) = line.trim_end().strip_suffix(" 1") {
                            self.command(
                                &format!("detach-client -t {}", quote(name)),
                                Expect::WatcherOff,
                            );
                            n += 1;
                        }
                    }
                }
                if let Some(u) = &mut self.unsharing {
                    u.listed = Some(r.ok);
                    u.detaching = n;
                }
                self.unshare_done(out);
            }
            Expect::WatcherOff => {
                if let Some(u) = &mut self.unsharing {
                    u.detaching = u.detaching.saturating_sub(1);
                    if r.ok {
                        u.detached += 1;
                    } else {
                        u.missed += 1;
                    }
                }
                self.unshare_done(out);
            }
            Expect::SessionOption(name) => {
                let value = r
                    .lines
                    .first()
                    .filter(|_| r.ok)
                    .map(|l| text(l))
                    .filter(|v| !v.is_empty());
                out.push(Event::SessionOption { name, value });
            }
            Expect::Windows => {
                for line in &r.lines {
                    self.add_window(line, true, out);
                }
            }
            Expect::Window => {
                if let Some(line) = r.lines.first() {
                    self.add_window(line, false, out);
                }
            }
            Expect::AgentCwd(start) => {
                let path = r
                    .lines
                    .first()
                    .filter(|_| r.ok)
                    .map(|l| text(l))
                    .filter(|p| p.starts_with('/'));
                self.agent_window(start, path);
            }
            Expect::AgentWindow(start) => {
                let ids = r.lines.first().filter(|_| r.ok).and_then(|l| {
                    let l = text(l);
                    let (w, p) = l.trim().split_once(' ')?;
                    Some((WindowId::parse(w)?, PaneId::parse(p)?))
                });
                let Some((window, pane)) = ids else {
                    out.push(Event::CommandFailed {
                        command: "new-window".into(),
                        message: r.lines.first().map(|l| text(l)).unwrap_or_default(),
                    });
                    return;
                };
                let name = agent_name(&start.command);
                out.push(Event::WindowCreated {
                    token: start.token,
                    window,
                });
                self.plain(format!(
                    "set-option -w -t {window} {AGENT_OPTION} {}",
                    quote(&name)
                ));
                if let Some(wt) = &start.worktree {
                    self.plain(format!(
                        "set-option -w -t {window} {WORKTREE_OPTION} {}",
                        quote(wt)
                    ));
                    self.worktree_marks.insert(window, wt.clone());
                    if let Some(w) = self.windows.get_mut(&window) {
                        w.worktree = Some(wt.clone());
                    }
                }
                let mut keys = start.command.clone().into_bytes();
                keys.push(b'\r');
                self.send_keys(pane, &keys);
                // Its window list line may have been asked before the mark.
                self.agent_marks.insert(window, name.clone());
                if let Some(w) = self.windows.get_mut(&window) {
                    w.agent = Some(name.clone());
                    out.push(Event::WindowAgent {
                        window,
                        agent: name,
                    });
                }
            }
            Expect::WindowName(id) => {
                let line = r.lines.first().filter(|_| r.ok).map(|l| text(l));
                if let (Some(line), Some(w)) = (line, self.windows.get_mut(&id)) {
                    let (auto, name) = line.split_once(' ').unwrap_or((&line, ""));
                    let name = sanitize::single_line(name);
                    let named = auto == "0" && !name.is_empty();
                    if named != w.named || name != w.name {
                        w.named = named;
                        w.name.clone_from(&name);
                        out.push(Event::WindowRenamed {
                            window: id,
                            name,
                            named,
                        });
                    }
                }
            }
            Expect::CaptureHistory(p) => {
                if let Some(s) = self.snapshots.get_mut(&p) {
                    s.history = if r.ok { r.lines } else { Vec::new() };
                }
            }
            Expect::CaptureJoined(p) => {
                if let Some(s) = self.snapshots.get_mut(&p) {
                    s.joined = if r.ok { r.lines } else { Vec::new() };
                }
            }
            Expect::Capture(p) => {
                if let Some(s) = self.snapshots.get_mut(&p) {
                    s.screen = if r.ok { r.lines } else { Vec::new() };
                }
                // Output so far is part of the capture.
                self.early.remove(&p);
            }
            Expect::CaptureSaved(p) => {
                if let Some(s) = self.snapshots.get_mut(&p) {
                    s.saved = if r.ok { r.lines } else { Vec::new() };
                }
            }
            Expect::Keys => {
                if r.ok
                    && let Some(line) = r.lines.first()
                {
                    out.push(Event::Keys(sanitize::single_line(
                        &String::from_utf8_lossy(line),
                    )));
                }
            }
            Expect::Sessions => {
                let names = r
                    .lines
                    .iter()
                    .map(|l| sanitize::single_line(&String::from_utf8_lossy(l)))
                    .filter(|n| !n.is_empty())
                    .take(MAX_SESSIONS)
                    .collect();
                out.push(Event::Sessions(names));
            }
            Expect::NewSession => {
                let name = r
                    .lines
                    .first()
                    .map(|l| String::from_utf8_lossy(l).into_owned());
                match name.filter(|n| r.ok && !n.is_empty() && !n.contains(['\n', '\r'])) {
                    Some(n) => self.switch_session(&n),
                    None => out.push(Event::CommandFailed {
                        command: "new-session".into(),
                        message: r.lines.first().map(|l| text(l)).unwrap_or_default(),
                    }),
                }
            }
            Expect::OwnClient => {
                let own = r
                    .lines
                    .first()
                    .map(|l| String::from_utf8_lossy(l).into_owned());
                if let Some(own) = own.filter(|o| r.ok && !o.is_empty()) {
                    let line = format!(
                        "list-clients -t {} -F '#{{client_name}}'",
                        quote(&format!("={}", self.session))
                    );
                    self.command(&line, Expect::Clients(own));
                }
            }
            Expect::PaneCwd(token, fallback) => {
                let path = r
                    .lines
                    .first()
                    .filter(|_| r.ok)
                    .map(|l| text(l))
                    .filter(|p| p.starts_with('/'));
                self.new_window_for(token, path.as_deref().or(fallback.as_deref()));
            }
            Expect::NewWindow(token) => {
                let id = r
                    .lines
                    .first()
                    .and_then(|l| WindowId::parse(String::from_utf8_lossy(l).trim()));
                match id.filter(|_| r.ok) {
                    Some(window) => out.push(Event::WindowCreated { token, window }),
                    None => out.push(Event::CommandFailed {
                        command: "new-window".into(),
                        message: r.lines.first().map(|l| text(l)).unwrap_or_default(),
                    }),
                }
            }
            Expect::Clients(own) => {
                let mut n = 0;
                for l in &r.lines {
                    let c = String::from_utf8_lossy(l).into_owned();
                    if !c.is_empty() && c != own {
                        self.plain(format!("detach-client -t {}", quote(&c)));
                        n += 1;
                    }
                }
                out.push(Event::DetachedOthers(n));
            }
            Expect::PaneState(p) => {
                let Some(snap) = self.snapshots.remove(&p) else {
                    return;
                };
                let state = r
                    .lines
                    .first()
                    .map(|l| String::from_utf8_lossy(l).into_owned())
                    .unwrap_or_default();
                let mut data = build_snapshot(&snap, &state);
                // Anything that came in meanwhile follows the snapshot.
                if let Some(early) = self.early.remove(&p) {
                    data.extend_from_slice(&early);
                }
                self.live.insert(p);
                out.push(Event::PaneSnapshot { pane: p, data });
            }
        }
    }
}

/// Terminal bytes that recreate a captured pane.
fn build_snapshot(snap: &Snapshot, state: &str) -> Vec<u8> {
    let f: Vec<u32> = state.split(' ').map(|v| v.parse().unwrap_or(0)).collect();
    let get = |i: usize| f.get(i).copied().unwrap_or(0);
    let (cx, cy, alternate) = (get(0), get(1), get(2) == 1);
    let height = get(14);
    // With no history, `-E -1` gives the screen's first line: not history.
    let history: &[Vec<u8>] = if get(15) > 0 { &snap.history } else { &[] };
    let mut out = Vec::new();
    let lines = |out: &mut Vec<u8>, lines: &[Vec<u8>]| {
        for (i, l) in lines.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b"\x1b[0m\r\n");
            }
            out.extend_from_slice(l);
        }
        out.extend_from_slice(b"\x1b[0m");
    };
    let mut normal: Vec<Vec<u8>> = history.to_vec();
    if alternate {
        normal.extend(snap.saved.iter().cloned());
        lines(&mut out, &normal);
        out.extend_from_slice(b"\x1b[?1049h\x1b[H\x1b[2J");
        lines(&mut out, &snap.screen);
    } else {
        // Joined lines, unless that capture failed.
        let screen = if snap.joined.is_empty() {
            &snap.screen
        } else {
            &snap.joined
        };
        normal.extend(screen.iter().cloned());
        lines(&mut out, &normal);
    }
    let (upper, lower) = (get(12), get(13));
    if height > 0 && (upper > 0 || lower + 1 < height) && upper < lower {
        out.extend_from_slice(format!("\x1b[{};{}r", upper + 1, lower + 1).as_bytes());
    }
    out.extend_from_slice(format!("\x1b[{};{}H", cy + 1, cx + 1).as_bytes());
    let modes: [(usize, bool, &str); 9] = [
        (3, false, "\x1b[?25l"),
        (4, true, "\x1b[4h"),
        (5, true, "\x1b[?1h"),
        (6, true, "\x1b="),
        (7, true, "\x1b[?1000h"),
        (8, true, "\x1b[?1002h"),
        (9, true, "\x1b[?1003h"),
        (10, true, "\x1b[?1006h"),
        (11, false, "\x1b[?7l"),
    ];
    for (i, when, seq) in modes {
        if f.len() > i && (get(i) == 1) == when {
            out.extend_from_slice(seq.as_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {

    #[test]
    fn reads_versions() {
        for (v, ok) in [
            ("3.4", true),
            ("3.3", true),
            ("3.3a", true),
            ("next-3.5", true),
            ("3.2a", false),
            ("2.9", false),
            ("4", true),
            ("master", true),
            ("", false),
            ("garbage", false),
        ] {
            assert_eq!(at_least(v, 3, 3), ok, "{v}");
        }
    }

    #[test]
    fn window_sizes_and_new_windows() {
        let mut c = Controller::new(80, 24, 10);
        // Before attaching, sizes are only remembered.
        c.resize_window(WindowId(2), 40, 10);
        assert!(c.take_output().is_empty());
        c.handle(Item::Notification(Notification::SessionChanged {
            session: SessionId(1),
            name: "s".into(),
        }));
        let out = String::from_utf8(c.take_output()).unwrap();
        assert!(out.contains("refresh-client -C @2:40x10\n"), "{out}");
        // The same size again sends nothing; a new one does.
        c.resize_window(WindowId(2), 40, 10);
        assert!(c.take_output().is_empty());
        c.resize_window(WindowId(2), 41, 10);
        assert_eq!(c.take_output(), b"refresh-client -C @2:41x10\n");
        c.new_window_for(9, Some("/srv/my app"));
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "new-window -d -P -F '#{window_id}' -c '/srv/my app'\n"
        );
        c.swap_windows(WindowId(1), WindowId(2));
        assert_eq!(c.take_output(), b"swap-window -d -s @1 -t @2\n");
    }

    #[test]
    fn a_window_beside_a_pane_starts_in_its_folder() {
        let mut c = Controller::new(80, 24, 0);
        c.new_window_beside(4, PaneId(3), Some("~"));
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "display -p -t %3 '#{pane_current_path}'\n"
        );
        assert!(c.handle(reply(&["/srv/my app"])).is_empty());
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "new-window -d -P -F '#{window_id}' -c '/srv/my app'\n"
        );
        assert_eq!(
            c.handle(reply(&["@7"])),
            vec![Event::WindowCreated {
                token: 4,
                window: WindowId(7)
            }]
        );
        // tmux does not know: the fallback.
        c.new_window_beside(5, PaneId(3), Some("~"));
        c.take_output();
        assert!(c.handle(reply(&[""])).is_empty());
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "new-window -d -P -F '#{window_id}' -c '~'\n"
        );
    }
    use super::*;

    fn control(d: &mut Demux, s: &str) -> Vec<Item> {
        d.feed(s.as_bytes())
            .into_iter()
            .filter_map(|s| match s {
                Segment::Control(i) => Some(i),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn ids() {
        assert_eq!(PaneId::parse("%12"), Some(PaneId(12)));
        assert_eq!(WindowId::parse("@0"), Some(WindowId(0)));
        assert_eq!(SessionId::parse("$3"), Some(SessionId(3)));
        assert_eq!(PaneId::parse("%"), None);
        assert_eq!(PaneId::parse("%1x"), None);
        assert_eq!(PaneId::parse("@1"), None);
        assert_eq!(PaneId(4).to_string(), "%4");
    }

    #[test]
    fn octal() {
        assert_eq!(
            decode_output(br"a\033[1mb\134c\015\012"),
            b"a\x1b[1mb\\c\r\n"
        );
        // Not an escape: kept as is.
        assert_eq!(decode_output(br"\9x\0"), br"\9x\0");
        assert_eq!(decode_output("é".as_bytes()), "é".as_bytes());
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("plain"), "'plain'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote("a\nkill-server"), "'a kill-server'");
    }

    #[test]
    fn layouts() {
        let l =
            Layout::parse("6b8b,100x30,0,0{50x30,0,0,0,49x30,51,0[49x15,51,0,1,49x14,51,16,2]}")
                .unwrap();
        assert_eq!((l.cols, l.rows), (100, 30));
        assert_eq!(l.panes(), vec![PaneId(0), PaneId(1), PaneId(2)]);
        let p2 = l.find(PaneId(2)).unwrap();
        assert_eq!((p2.cols, p2.rows, p2.x, p2.y), (49, 14, 51, 16));
        let LayoutKind::Columns(c) = &l.kind else {
            panic!()
        };
        assert!(matches!(c[1].kind, LayoutKind::Rows(_)));
        assert_eq!(
            Layout::parse("b25d,80x24,0,0,0").unwrap().panes(),
            vec![PaneId(0)]
        );
        assert_eq!(
            Layout::parse("80x24,0,0,7").unwrap().panes(),
            vec![PaneId(7)]
        );
        for bad in [
            "",
            "b25d,80x24,0,0",
            "b25d,80x24,0,0{",
            "b25d,80x24,0,0,0,",
            "x",
        ] {
            assert!(Layout::parse(bad).is_none(), "{bad}");
        }
        let deep = format!("{}1x1,0,0,0{}", "1x1,0,0{".repeat(100), "}".repeat(100));
        assert!(Layout::parse(&deep).is_none());
    }

    #[test]
    fn notifications() {
        let n = |s: &str| Notification::parse(s.as_bytes()).unwrap();
        assert_eq!(
            n(r"%output %3 hi\015\012"),
            Notification::Output {
                pane: PaneId(3),
                data: b"hi\r\n".to_vec()
            }
        );
        assert_eq!(
            n(r"%extended-output %3 12 : x\033"),
            Notification::Output {
                pane: PaneId(3),
                data: b"x\x1b".to_vec()
            }
        );
        assert_eq!(
            n("%window-renamed @1 name with spaces\u{202e}"),
            Notification::WindowRenamed {
                window: WindowId(1),
                name: "name with spaces".into()
            }
        );
        assert_eq!(
            n("%window-pane-changed @0 %1"),
            Notification::WindowPaneChanged {
                window: WindowId(0),
                pane: PaneId(1)
            }
        );
        assert_eq!(n("%exit"), Notification::Exit(None));
        assert_eq!(
            n("%exit detached"),
            Notification::Exit(Some("detached".into()))
        );
        assert_eq!(
            n("%sessions-changed"),
            Notification::Other("%sessions-changed".into())
        );
        assert!(Notification::parse(b"%output nope x").is_none());
        assert!(Notification::parse(b"%layout-change @0 garbage x x").is_none());
    }

    #[test]
    fn demux_switches_modes() {
        let mut d = Demux::new();
        // START split across reads, with shell output before it.
        let a = d.feed(b"$ tmux -CC\r\n\x1bP10");
        assert_eq!(a, vec![Segment::Terminal(b"$ tmux -CC\r\n".to_vec())]);
        let b = d.feed(b"00p%begin 1 2 0\r\n%end 1 2 0\r\n%window-add @0\r\n%out");
        assert_eq!(b[0], Segment::ControlStart);
        assert_eq!(
            b[1],
            Segment::Control(Item::Reply(Reply {
                number: 2,
                ok: true,
                ours: false,
                lines: vec![]
            }))
        );
        assert_eq!(
            b[2],
            Segment::Control(Item::Notification(Notification::WindowAdd(WindowId(0))))
        );
        assert!(d.in_control());
        let c = d.feed(b"put %0 x\r\n%exit\r\n\x1b\\$ ");
        assert_eq!(
            c,
            vec![
                Segment::Control(Item::Notification(Notification::Output {
                    pane: PaneId(0),
                    data: b"x".to_vec()
                })),
                Segment::Control(Item::Notification(Notification::Exit(None))),
                Segment::ControlEnd,
                Segment::Terminal(b"$ ".to_vec()),
            ]
        );
        assert!(!d.in_control());
    }

    #[test]
    fn demux_holds_back_only_a_possible_start() {
        let mut d = Demux::new();
        assert_eq!(d.feed(b"ab\x1b"), vec![Segment::Terminal(b"ab".to_vec())]);
        assert_eq!(d.feed(b"[1m"), vec![Segment::Terminal(b"\x1b[1m".to_vec())]);
        assert_eq!(d.feed(b"plain"), vec![Segment::Terminal(b"plain".to_vec())]);
    }

    #[test]
    fn blocks_keep_raw_lines_and_need_their_own_guard() {
        let mut d = Demux::control();
        let items = control(
            &mut d,
            "\x1bP1000p%begin 5 9 1\r\n\x1b[1mbold\x1b[0m\r\n%end 5 8 1\r\n%end 5 9 1\r\n%begin 5 10 1\r\nbad\r\n%error 5 10 1\r\n",
        );
        assert_eq!(
            items,
            vec![
                Item::Reply(Reply {
                    number: 9,
                    ok: true,
                    ours: true,
                    lines: vec![b"\x1b[1mbold\x1b[0m".to_vec(), b"%end 5 8 1".to_vec()]
                }),
                Item::Reply(Reply {
                    number: 10,
                    ok: false,
                    ours: true,
                    lines: vec![b"bad".to_vec()]
                }),
            ]
        );
    }

    fn reply(lines: &[&str]) -> Item {
        Item::Reply(Reply {
            number: 0,
            ok: true,
            ours: true,
            lines: lines.iter().map(|l| l.as_bytes().to_vec()).collect(),
        })
    }

    fn note(s: &str) -> Item {
        Item::Notification(Notification::parse(s.as_bytes()).unwrap())
    }

    fn failed(lines: &[&str]) -> Item {
        let mut r = reply(lines);
        if let Item::Reply(r) = &mut r {
            r.ok = false;
        }
        r
    }

    /// A controller attached to session `pair` on a server of `version` at
    /// `socket`, its commands so far taken; the replies left for after the
    /// server's are answered empty.
    fn attached_to(version: &str, socket: &str) -> Controller {
        let mut c = Controller::new(80, 24, 100);
        c.handle(note("%session-changed $0 pair"));
        c.take_output();
        c.handle(reply(&[]));
        c.handle(reply(&[&format!("{version} {socket}")]));
        while !c.expect.is_empty() {
            c.handle(reply(&[]));
        }
        c
    }

    #[test]
    fn shares_only_when_tmux_keeps_the_promise() {
        let shared = "/tmp/ferossh-share-alice/default";
        let bob = vec!["bob".to_owned(), "bad name".to_owned()];
        // Not the shared server.
        let mut c = attached_to("3.9", "/tmp/tmux-1000/default");
        assert_eq!(
            c.open_share(&bob, true),
            Err(share::Refused::NotShareServer)
        );
        // No access list before 3.3.
        let mut c = attached_to("3.2a", shared);
        assert_eq!(
            c.open_share(&bob, true),
            Err(share::Refused::NoAccessList("3.2a".into()))
        );
        // Read-only needs 3.9, and a release.
        let mut c = attached_to("3.4", shared);
        assert_eq!(
            c.open_share(&bob, false),
            Err(share::Refused::NotReadOnly("3.4".into()))
        );
        let mut c = attached_to("next-3.9", shared);
        assert!(matches!(
            c.open_share(&bob, false),
            Err(share::Refused::NotReadOnly(_))
        ));
        assert!(c.take_output().is_empty());
        let mut c = attached_to("3.9", shared);
        assert_eq!(c.open_share(&bob, false).as_deref(), Ok(shared));
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "server-access -r 'bob'\nrun-shell 'chmod 666 /tmp/ferossh-share-alice/default'\n"
        );
        assert_eq!(
            c.handle(failed(&["no such user"])),
            vec![Event::ShareRefused {
                account: "bob".into(),
                message: "no such user".into()
            }]
        );
        // Let them type: 3.3 is enough.
        let mut c = attached_to("3.4", shared);
        assert!(c.open_share(&bob, true).is_ok());
        assert!(
            String::from_utf8(c.take_output())
                .unwrap()
                .starts_with("server-access -w 'bob'\n")
        );
        assert_eq!(c.open_share(&[], true), Err(share::Refused::NoAccounts));
    }

    #[test]
    fn stop_sharing_takes_everyone_off_and_says_so() {
        let mut c = attached_to("3.4", "/tmp/ferossh-share-alice/default");
        assert!(c.stop_sharing());
        assert!(!c.stop_sharing(), "one at a time");
        let cmds = String::from_utf8(c.take_output()).unwrap();
        let lines: Vec<&str> = cmds.lines().collect();
        assert_eq!(
            lines,
            [
                "run-shell 'chmod 600 /tmp/ferossh-share-alice/default'",
                "server-access -l",
                "list-clients -t '=pair' -F '#{client_name} #{client_readonly}'",
            ]
        );
        assert!(c.handle(reply(&[])).is_empty());
        assert!(
            c.handle(reply(&["alice (W)", "bob (R)", "root (W)", "carol x (W)"]))
                .is_empty()
        );
        // Two watchers, one of them read-only (this client is not).
        assert!(c.handle(reply(&["/dev/pts/3 0", "client-77 1"])).is_empty());
        let cmds = String::from_utf8(c.take_output()).unwrap();
        assert_eq!(
            cmds,
            "server-access -d 'bob'\nserver-access -d 'carol x'\nserver-access -l\n\
             detach-client -t 'client-77'\n"
        );
        assert!(c.handle(reply(&[])).is_empty());
        assert!(c.handle(reply(&[])).is_empty());
        assert!(c.handle(reply(&["alice (W)", "carol x (W)"])).is_empty());
        let ev = c.handle(reply(&[]));
        assert_eq!(
            ev,
            vec![Event::Unshared(share::Unshared {
                access: share::Access::Left(vec!["carol x".into()]),
                listed: true,
                detached: 1,
                missed: 0,
            })]
        );
        // Done: another one may start.
        assert!(c.stop_sharing());
    }

    #[test]
    fn stop_sharing_on_the_private_server() {
        let mut c = attached_to("3.4", "/tmp/tmux-1000/default");
        assert!(c.stop_sharing());
        let cmds = String::from_utf8(c.take_output()).unwrap();
        assert!(cmds.starts_with("list-clients"), "{cmds}");
        let ev = c.handle(failed(&["no clients"]));
        assert_eq!(
            ev,
            vec![Event::Unshared(share::Unshared {
                access: share::Access::Private,
                listed: false,
                detached: 0,
                missed: 0,
            })]
        );
    }

    #[test]
    fn agent_names_are_the_program() {
        assert_eq!(agent_name("claude --resume"), "claude");
        assert_eq!(agent_name("/opt/bin/aider --model x"), "aider");
        assert_eq!(agent_name("FOO=1 codex"), "codex");
        assert_eq!(agent_name("rm;x$(y)"), "rmxy");
        assert_eq!(agent_name("   "), "agent");
    }

    #[test]
    fn an_agent_starts_in_a_marked_window_in_the_panes_folder() {
        let mut c = attached_to("3.4", "/tmp/tmux-1000/default");
        c.start_agent(7, Some(PaneId(3)), Some("/fallback"), " claude --resume ");
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "display -p -t %3 '#{pane_current_path}'\n"
        );
        assert!(c.handle(reply(&["/srv/my #1"])).is_empty());
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "new-window -d -P -F '#{window_id} #{pane_id}' -n 'claude' -c '/srv/my ##1'\n"
        );
        // tmux says the window is there before the reply; its line,
        // asked at once, does not have the mark yet.
        c.handle(note("%window-add @4"));
        let ev = c.handle(reply(&["@4 %9"]));
        assert_eq!(
            ev,
            vec![Event::WindowCreated {
                token: 7,
                window: WindowId(4)
            }]
        );
        let cmds = String::from_utf8(c.take_output()).unwrap();
        let lines: Vec<&str> = cmds.lines().collect();
        assert!(lines[0].starts_with("display -p -t @4 "), "{cmds}");
        assert_eq!(lines[1], "set-option -w -t @4 @ferossh-agent 'claude'");
        assert_eq!(
            lines[2],
            "send-keys -t %9 -H 63 6c 61 75 64 65 20 2d 2d 72 65 73 75 6d 65 0d"
        );
        let ev = c.handle(reply(&["@4 1 0 b25e,80x24,0,0,9 1   claude"]));
        assert!(
            matches!(&ev[0], Event::WindowAdded(w) if w.agent.as_deref() == Some("claude")),
            "{ev:?}"
        );
        // A window tmux lists with the mark (another PC started it).
        while !c.expect.is_empty() {
            c.handle(reply(&[]));
        }
        c.handle(note("%window-add @5"));
        c.take_output();
        let ev = c.handle(reply(&["@5 2 0 b25e,80x24,0,0,10 1 codex  codex"]));
        assert!(
            matches!(&ev[0], Event::WindowAdded(w) if w.agent.as_deref() == Some("codex") && w.name == "codex")
        );
        // Folder unknown: the fallback; no pane: straight to the window.
        while !c.expect.is_empty() {
            c.handle(reply(&[]));
        }
        c.take_output();
        c.start_agent(8, Some(PaneId(3)), Some("/home/u"), "aider");
        c.handle(failed(&["no pane"]));
        c.start_agent(9, None, None, "x");
        let cmds = String::from_utf8(c.take_output()).unwrap();
        assert!(cmds.contains("-n 'aider' -c '/home/u'\n"), "{cmds}");
        assert!(cmds.ends_with("-n 'x'\n"), "{cmds}");
        // Nothing for an empty command or one with control characters.
        c.start_agent(10, None, None, "  ");
        c.start_agent(10, None, None, "a\nb");
        assert!(c.take_output().is_empty());
    }

    #[test]
    fn an_agent_in_a_worktree_has_its_window_marked_with_it() {
        let mut c = attached_to("3.4", "/tmp/tmux-1000/default");
        c.start_agent_in_worktree(4, "/srv/app-claude", "claude /srv/app-claude", "claude");
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "new-window -d -P -F '#{window_id} #{pane_id}' -n 'claude' -c '/srv/app-claude'\n"
        );
        let ev = c.handle(reply(&["@6 %11"]));
        assert_eq!(
            ev,
            vec![Event::WindowCreated {
                token: 4,
                window: WindowId(6)
            }]
        );
        let cmds = String::from_utf8(c.take_output()).unwrap();
        assert!(
            cmds.contains("set-option -w -t @6 @ferossh-worktree 'claude /srv/app-claude'\n"),
            "{cmds}"
        );
        // Its line, asked before the mark, still knows it.
        while !c.expect.is_empty() {
            c.handle(reply(&[]));
        }
        c.handle(note("%window-add @6"));
        c.take_output();
        let ev = c.handle(reply(&["@6 3 0 b25e,80x24,0,0,11 1   claude"]));
        assert!(
            matches!(&ev[0], Event::WindowAdded(w)
                if w.worktree.as_deref() == Some("claude /srv/app-claude") && w.name == "claude"),
            "{ev:?}"
        );
        // Read back from tmux, spaces and all; the name after the tab.
        c.handle(note("%window-add @7"));
        c.take_output();
        let ev = c.handle(reply(&[
            "@7 4 0 b25e,80x24,0,0,12 1 codex codex-2\\ /srv/my\\ app\\'s\\ codex-2 my name",
        ]));
        assert!(
            matches!(&ev[0], Event::WindowAdded(w)
                if w.worktree.as_deref() == Some("codex-2 /srv/my app's codex-2")
                    && w.agent.as_deref() == Some("codex")
                    && w.name == "my name"),
            "{ev:?}"
        );
        // Nothing for a folder or worktree that could not go on one line.
        c.start_agent_in_worktree(5, "", "x /y", "claude");
        c.start_agent_in_worktree(5, "/y", "x\n/y", "claude");
        assert!(c.take_output().is_empty());
    }

    #[test]
    fn a_window_knows_whether_its_name_was_given() {
        let mut c = attached_to("3.4", "/tmp/tmux-1000/default");
        c.handle(note("%window-add @1"));
        c.take_output();
        let ev = c.handle(reply(&["@1 1 0 b25e,80x24,0,0,2 1   bash"]));
        assert!(matches!(&ev[0], Event::WindowAdded(w) if w.name == "bash" && !w.named));
        while !c.expect.is_empty() {
            c.handle(reply(&[]));
        }
        c.take_output();
        let renamed = |name: &str, named| Event::WindowRenamed {
            window: WindowId(1),
            name: name.into(),
            named,
        };
        // Renamed: shown at once, then tmux is asked whether it was given.
        assert_eq!(
            c.handle(note("%window-renamed @1 my db")),
            vec![renamed("my db", false)]
        );
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "display -p -t @1 '#{automatic-rename} #{window_name}'\n"
        );
        assert_eq!(c.handle(reply(&["0 my db"])), vec![renamed("my db", true)]);
        assert!(c.windows()[&WindowId(1)].named);
        // tmux names it after its program again.
        c.handle(note("%window-renamed @1 vim"));
        assert_eq!(c.handle(reply(&["1 vim"])), vec![renamed("vim", false)]);
        // An answer that changes nothing says nothing; an empty given
        // name is no name.
        c.handle(note("%window-renamed @1 vim"));
        assert!(c.handle(reply(&["1 vim"])).is_empty());
        c.handle(note("%window-renamed @1 "));
        assert!(c.handle(reply(&["0 "])).is_empty());
        assert!(!c.windows()[&WindowId(1)].named);
        // A window tmux has never shown here is not asked about.
        assert!(c.handle(note("%window-renamed @7 x")).is_empty());
        c.take_output();
        assert!(c.take_output().is_empty());
        // Renaming from here; an empty name gives it back to tmux.
        c.rename_window(WindowId(1), "it's db");
        c.rename_window(WindowId(1), " ");
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "rename-window -t @1 'it'\\''s db'\nset-option -w -t @1 automatic-rename on\n"
        );
    }

    #[test]
    fn controller_attaches_snapshots_and_tracks_windows() {
        let mut c = Controller::new(80, 24, 100);
        // Nothing is sent before tmux has attached.
        c.resize(100, 30);
        assert!(c.take_output().is_empty());
        // Output before the panes are known is held back.
        assert!(c.handle(note(r"%output %0 early")).is_empty());
        let ev = c.handle(note("%session-changed $0 main"));
        assert_eq!(
            ev,
            vec![Event::Attached {
                session: "main".into()
            }]
        );
        let cmds = String::from_utf8(c.take_output()).unwrap();
        let lines: Vec<&str> = cmds.lines().collect();
        assert_eq!(lines[0], "refresh-client -C 100x30");
        assert!(lines[1].starts_with("display -p '#{version}"), "{cmds}");
        assert_eq!(
            lines[2],
            "refresh-client -B 'ferossh-layout::#{@ferossh-layout}'"
        );
        assert_eq!(lines[3], "show-options -v -q @ferossh-mode");
        assert_eq!(lines[4], "show-options -v -q @ferossh-layout");
        assert!(lines[5].starts_with("list-windows -F '"), "{cmds}");
        assert!(c.handle(reply(&[])).is_empty());
        assert_eq!(
            c.handle(reply(&["3.4 /tmp/tmux-1000/default"])),
            vec![Event::Server {
                version: "3.4".into(),
                socket: "/tmp/tmux-1000/default".into()
            }]
        );
        // An older tmux without -B: no error.
        let mut failed = reply(&["unknown flag -B"]);
        if let Item::Reply(r) = &mut failed {
            r.ok = false;
        }
        assert!(c.handle(failed).is_empty());
        assert_eq!(
            c.handle(reply(&["ferossh"])),
            vec![Event::SessionOption {
                name: "@ferossh-mode".into(),
                value: Some("ferossh".into())
            }]
        );
        assert_eq!(
            c.handle(reply(&[])),
            vec![Event::SessionOption {
                name: "@ferossh-layout".into(),
                value: None
            }]
        );
        let ev = c.handle(reply(&["@0 0 1 b25d,80x24,0,0,0 1   bash"]));
        assert!(
            matches!(&ev[0], Event::WindowAdded(w) if w.name == "bash" && w.index == 0 && !w.named)
        );
        assert!(matches!(
            &ev[1],
            Event::Layout {
                window: WindowId(0),
                ..
            }
        ));
        assert_eq!(ev[2], Event::ActiveWindow(WindowId(0)));
        let cmd = String::from_utf8(c.take_output()).unwrap();
        assert!(
            cmd.starts_with(
                "capture-pane -p -e -J -t %0 -S -100 -E -1 ; capture-pane -p -e -J -t %0 -S 0 ; \
                 capture-pane -p -e -t %0 -S 0 ; capture-pane -a -q"
            ),
            "{cmd}"
        );
        // The capture already contains "early"; later output follows the
        // snapshot. No history: what `-E -1` gives is left out.
        assert!(c.handle(reply(&["not history"])).is_empty());
        assert!(c.handle(reply(&["$ early", ""])).is_empty());
        assert!(c.handle(reply(&["$ ea", "rly", ""])).is_empty());
        assert!(c.handle(note(r"%output %0 late")).is_empty());
        assert!(c.handle(reply(&[])).is_empty());
        let ev = c.handle(reply(&["7 0 0 1 0 0 0 0 0 0 0 1 0 23 24 0"]));
        let Event::PaneSnapshot { pane, data } = &ev[0] else {
            panic!("{ev:?}")
        };
        assert_eq!(*pane, PaneId(0));
        assert_eq!(data.as_slice(), b"$ early\x1b[0m\r\n\x1b[0m\x1b[1;8Hlate");
        // Live now.
        assert_eq!(
            c.handle(note(r"%output %0 x")),
            vec![Event::PaneOutput {
                pane: PaneId(0),
                data: b"x".to_vec()
            }]
        );
        // A split: the new pane is live from the start.
        let ev = c.handle(note(
            "%layout-change @0 6b8b,80x24,0,0{40x24,0,0,0,39x24,41,0,1} x *",
        ));
        assert!(matches!(&ev[0], Event::Layout { .. }));
        assert_eq!(c.window_of(PaneId(1)), Some(WindowId(0)));
        // Pane 0 got narrower: captured again. Output from before the
        // capture is part of it; output after it follows the snapshot.
        let cmd = String::from_utf8(c.take_output()).unwrap();
        assert!(cmd.starts_with("capture-pane -p -e -J -t %0 "), "{cmd}");
        assert!(c.handle(note(r"%output %0 during")).is_empty());
        assert!(c.handle(reply(&["older"])).is_empty());
        assert!(c.handle(reply(&["$ early"])).is_empty());
        assert!(c.handle(reply(&["$ early"])).is_empty());
        assert!(c.handle(note(r"%output %0 after")).is_empty());
        assert!(c.handle(reply(&[])).is_empty());
        let ev = c.handle(reply(&["0 1 0 1 0 0 0 0 0 0 0 1 0 23 24 5"]));
        let Event::PaneSnapshot { data, .. } = &ev[0] else {
            panic!("{ev:?}")
        };
        assert!(data.ends_with(b"after"));
        assert!(
            data.starts_with(b"older\x1b[0m\r\n$ early"),
            "history first"
        );
        assert!(!data.windows(6).any(|w| w == b"during"));
        // A new window: described by a query; its early output is kept.
        assert!(c.handle(note("%window-add @1")).is_empty());
        assert!(c.handle(note(r"%output %2 prompt")).is_empty());
        assert!(
            String::from_utf8(c.take_output())
                .unwrap()
                .starts_with("display -p -t @1 ")
        );
        let ev = c.handle(reply(&["@1 1 1 b25e,80x24,0,0,2 0   w2"]));
        assert!(ev.contains(&Event::PaneOutput {
            pane: PaneId(2),
            data: b"prompt".to_vec()
        }));
        assert!(c.take_output().is_empty());
        assert_eq!(
            c.handle(note("%window-close @1")),
            vec![Event::WindowClosed(WindowId(1))]
        );
        assert_eq!(c.windows().len(), 1);
        // A window whose last pane exited comes as unlinked (tmux 3.4); one
        // of another session is not known here and changes nothing.
        assert_eq!(
            c.handle(note("%unlinked-window-close @0")),
            vec![Event::WindowClosed(WindowId(0))]
        );
        assert!(c.windows().is_empty());
        assert!(c.handle(note("%unlinked-window-close @9")).is_empty());
    }

    #[test]
    fn controller_commands_and_errors() {
        let mut c = Controller::new(80, 24, 0);
        assert!(c.take_output().is_empty());
        c.send_keys(PaneId(1), b"ls\r");
        c.rename_window(WindowId(2), "x'; kill-server");
        c.split(PaneId(1), Split::Down);
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "send-keys -t %1 -H 6c 73 0d\nrename-window -t @2 'x'\\''; kill-server'\nsplit-window -v -t %1\n"
        );
        let _ = c.handle(reply(&[]));
        let ev = c.handle(Item::Reply(Reply {
            number: 0,
            ok: false,
            ours: true,
            lines: vec![b"can't find window: @2".to_vec()],
        }));
        assert_eq!(
            ev,
            vec![Event::CommandFailed {
                command: "rename-window -t @2 'x'\\''; kill-server'".into(),
                message: "can't find window: @2".into()
            }]
        );
        assert!(c.send_key(PaneId(3), "C-S-Up"));
        assert!(!c.send_key(PaneId(3), "Up; kill-server"));
        assert!(!c.send_key(PaneId(3), ""));
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap(),
            "send-keys -t %3 C-S-Up\n"
        );
        c.send_keys(PaneId(0), &[b'a'; 300]);
        assert_eq!(
            String::from_utf8(c.take_output()).unwrap().lines().count(),
            2
        );
    }

    #[test]
    fn follows_the_saved_layout_and_sets_options() {
        let mut c = Controller::new(80, 24, 0);
        let text = "ferossh1 active=0 tab=r500(@1,@2)/@2";
        assert_eq!(
            c.handle(note(&format!(
                "%subscription-changed ferossh-layout $0 - - - : {text}"
            ))),
            vec![Event::SessionOption {
                name: "@ferossh-layout".into(),
                value: Some(text.into())
            }]
        );
        assert_eq!(
            c.handle(note("%subscription-changed ferossh-layout $0 - - - : ")),
            vec![Event::SessionOption {
                name: "@ferossh-layout".into(),
                value: None
            }]
        );
        // Another subscription is not ours.
        assert!(
            c.handle(note("%subscription-changed other $0 - - - : x"))
                .is_empty()
        );
        c.set_option(saved::OPTION, text);
        assert_eq!(
            c.take_output(),
            format!("set-option -q @ferossh-layout '{text}'\n").into_bytes()
        );
    }

    #[test]
    fn snapshot_of_alternate_screen_and_modes() {
        let snap = Snapshot {
            history: vec![b"old".to_vec()],
            // Joined lines are not used for the alternate screen.
            joined: vec![b"v".to_vec()],
            screen: vec![b"vim".to_vec()],
            saved: vec![b"$ vim".to_vec()],
        };
        let d = build_snapshot(&snap, "2 0 1 0 0 1 1 0 1 0 1 1 0 9 24 1");
        assert_eq!(
            d.as_slice(),
            &b"old\x1b[0m\r\n$ vim\x1b[0m\x1b[?1049h\x1b[H\x1b[2Jvim\x1b[0m\x1b[1;10r\x1b[1;3H\x1b[?25l\x1b[?1h\x1b=\x1b[?1002h\x1b[?1006h"[..]
        );
    }

    #[test]
    fn reads_the_key_settings() {
        let mut c = Controller::new(80, 24, 0);
        c.handle(note("%session-changed $1 main"));
        c.take_output();
        for _ in 0..6 {
            c.handle(reply(&[]));
        }
        c.read_keys();
        assert_eq!(
            c.take_output(),
            b"display -p '#{prefix} #{prefix2} #{base-index} #{repeat-time}'\n"
        );
        assert_eq!(
            c.handle(reply(&["C-a None 1 500"])),
            vec![Event::Keys("C-a None 1 500".into())]
        );
        // A failed query says nothing.
        c.read_keys();
        let mut failed = reply(&["bad"]);
        if let Item::Reply(r) = &mut failed {
            r.ok = false;
        }
        assert!(c.handle(failed).is_empty());
    }

    #[test]
    fn sessions_switch_and_detach_others() {
        let mut c = Controller::new(80, 24, 0);
        c.handle(note("%session-changed $1 it's"));
        c.take_output();
        // refresh-client -C, display (server), refresh-client -B, two
        // show-options, list-windows.
        for _ in 0..6 {
            c.handle(reply(&[]));
        }
        c.list_sessions();
        assert_eq!(c.take_output(), b"list-sessions -F '#{session_name}'\n");
        assert_eq!(
            c.handle(reply(&["main", "it's", "x\x1b[2J"])),
            vec![Event::Sessions(vec![
                "main".into(),
                "it's".into(),
                "x[2J".into()
            ])]
        );
        c.switch_session("main");
        assert_eq!(c.take_output(), b"switch-client -t '=main'\n");
        c.handle(reply(&[]));
        c.new_session();
        assert_eq!(c.take_output(), b"new-session -d -P -F '#{session_name}'\n");
        assert!(c.handle(reply(&["3"])).is_empty());
        assert_eq!(c.take_output(), b"switch-client -t '=3'\n");
        c.handle(reply(&[]));
        c.detach_others();
        assert_eq!(c.take_output(), b"display -p '#{client_name}'\n");
        assert!(c.handle(reply(&["/dev/pts/1"])).is_empty());
        assert_eq!(
            c.take_output(),
            b"list-clients -t '=it'\\''s' -F '#{client_name}'\n"
        );
        assert_eq!(
            c.handle(reply(&["/dev/pts/1", "/dev/pts/4", "client-77"])),
            vec![Event::DetachedOthers(2)]
        );
        assert_eq!(
            c.take_output(),
            b"detach-client -t '/dev/pts/4'\ndetach-client -t 'client-77'\n"
        );
    }
}
