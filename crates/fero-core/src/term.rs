// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Terminal emulation: VT parsing and the screen grid, via `alacritty_terminal`.
//!
//! Feed the bytes from an SSH channel into [`Terminal::advance`], send
//! [`Terminal::take_responses`] back to the server (answers to device status
//! queries and similar), and render [`Terminal::term`] or
//! [`Terminal::screen_lines`].
//!
//! Everything the server sends is untrusted:
//!
//! - clipboard writes (OSC 52) are **off** unless enabled in
//!   [`TerminalSettings`]; clipboard reads are never allowed;
//! - window titles are sanitised before they are reported;
//! - colour and pixel-size queries are not answered for now.

use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, Osc52, Term};
use alacritty_terminal::vte::ansi::Processor;

use crate::sanitize;

/// Re-export, so renderers use the same version as the core.
pub use alacritty_terminal;

/// Terminal behaviour that can be configured per session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TerminalSettings {
    /// Lines of scrollback.
    pub scrollback_lines: usize,
    /// Let the server write to the clipboard with OSC 52. Off by default.
    pub allow_clipboard_write: bool,
    /// Report title changes from the server (sanitised). On by default.
    pub allow_title_change: bool,
}

impl Default for TerminalSettings {
    fn default() -> Self {
        Self {
            scrollback_lines: 10_000,
            allow_clipboard_write: false,
            allow_title_change: true,
        }
    }
}

impl TerminalSettings {
    /// Set the scrollback size.
    #[must_use]
    pub fn with_scrollback_lines(mut self, lines: usize) -> Self {
        self.scrollback_lines = lines;
        self
    }

    /// Allow or forbid OSC 52 clipboard writes.
    #[must_use]
    pub fn with_clipboard_write(mut self, allow: bool) -> Self {
        self.allow_clipboard_write = allow;
        self
    }

    /// Allow or ignore title changes.
    #[must_use]
    pub fn with_title_change(mut self, allow: bool) -> Self {
        self.allow_title_change = allow;
        self
    }
}

/// Events for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TerminalEvent {
    /// The server set the window title (sanitised).
    Title(String),
    /// The server reset the window title.
    ResetTitle,
    /// Bell.
    Bell,
    /// The server asked to put text on the clipboard. Only emitted when
    /// [`TerminalSettings::allow_clipboard_write`] is set.
    ClipboardWrite(String),
}

#[derive(Default)]
struct Pending {
    responses: Vec<u8>,
    events: Vec<TerminalEvent>,
}

/// Receives events from `alacritty_terminal`. Opaque; needed in the type
/// returned by [`Terminal::term`].
#[derive(Clone)]
pub struct Listener {
    pending: Arc<Mutex<Pending>>,
    settings: TerminalSettings,
}

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        let Ok(mut p) = self.pending.lock() else {
            return;
        };
        match event {
            Event::PtyWrite(s) => p.responses.extend_from_slice(s.as_bytes()),
            Event::Title(t) if self.settings.allow_title_change => {
                p.events
                    .push(TerminalEvent::Title(sanitize::single_line(&t)));
            }
            Event::ResetTitle if self.settings.allow_title_change => {
                p.events.push(TerminalEvent::ResetTitle);
            }
            Event::Bell => p.events.push(TerminalEvent::Bell),
            Event::ClipboardStore(_, text) if self.settings.allow_clipboard_write => {
                p.events.push(TerminalEvent::ClipboardWrite(text));
            }
            // Clipboard reads, colour and size queries: not answered.
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Size {
    cols: usize,
    rows: usize,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows
    }

    fn screen_lines(&self) -> usize {
        self.rows
    }

    fn columns(&self) -> usize {
        self.cols
    }
}

/// A terminal screen fed by an SSH channel.
pub struct Terminal {
    term: Term<Listener>,
    parser: Processor,
    pending: Arc<Mutex<Pending>>,
    mouse_off: MouseOff,
}

/// Finds the sequences that turn a mouse mode off (`CSI ? 1000 l` and
/// kin). In xterm and tmux turning off any one of them stops mouse
/// reporting; the parser only drops the one named, so a program that
/// turned on two (htop: clicks and motion) and off one leaves the shell
/// getting mouse reports as text. Tracked across reads.
#[derive(Debug, Default)]
struct MouseOff {
    state: u8,
    param: u32,
    hit: bool,
}

impl MouseOff {
    /// Feed one byte; `true` right after a sequence that turns mouse
    /// reporting off.
    fn feed(&mut self, b: u8) -> bool {
        match (self.state, b) {
            (_, 0x1b) => self.state = 1,
            (1, b'[') => self.state = 2,
            (2, b'?') => {
                self.state = 3;
                self.param = 0;
                self.hit = false;
            }
            (3, b'0'..=b'9') => {
                self.param = self
                    .param
                    .saturating_mul(10)
                    .saturating_add(u32::from(b - b'0'));
            }
            (3, b';') => {
                self.hit |= matches!(self.param, 9 | 1000..=1003);
                self.param = 0;
            }
            (3, b'l') => {
                self.state = 0;
                return self.hit || matches!(self.param, 9 | 1000..=1003);
            }
            _ => self.state = 0,
        }
        false
    }
}

/// All the mouse tracking modes off.
const ALL_MOUSE_OFF: &[u8] = b"\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l";

impl std::fmt::Debug for Terminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Terminal")
            .field("cols", &self.term.columns())
            .field("rows", &self.term.screen_lines())
            .finish_non_exhaustive()
    }
}

impl Terminal {
    /// A terminal of `cols` × `rows` (each at least 1).
    #[must_use]
    pub fn new(cols: u16, rows: u16, settings: TerminalSettings) -> Self {
        let pending = Arc::new(Mutex::new(Pending::default()));
        let config = Config {
            scrolling_history: settings.scrollback_lines,
            osc52: if settings.allow_clipboard_write {
                Osc52::OnlyCopy
            } else {
                Osc52::Disabled
            },
            ..Config::default()
        };
        let listener = Listener {
            pending: pending.clone(),
            settings,
        };
        let term = Term::new(config, &size(cols, rows), listener);
        Self {
            term,
            parser: Processor::new(),
            pending,
            mouse_off: MouseOff::default(),
        }
    }

    /// Process output from the server.
    pub fn advance(&mut self, bytes: &[u8]) {
        let mut from = 0;
        for (i, b) in bytes.iter().enumerate() {
            if self.mouse_off.feed(*b) {
                self.parser.advance(&mut self.term, &bytes[from..=i]);
                self.parser.advance(&mut self.term, ALL_MOUSE_OFF);
                from = i + 1;
            }
        }
        self.parser.advance(&mut self.term, &bytes[from..]);
    }

    /// Resize the screen. Send the new size to the server too
    /// ([`crate::ssh::Channel::resize`]).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.term.resize(size(cols, rows));
    }

    /// Bytes the terminal wants to send back to the server (replies to
    /// queries such as "where is the cursor"). Write them to the channel.
    pub fn take_responses(&mut self) -> Vec<u8> {
        self.pending
            .lock()
            .map(|mut p| std::mem::take(&mut p.responses))
            .unwrap_or_default()
    }

    /// Events for the UI since the last call.
    pub fn take_events(&mut self) -> Vec<TerminalEvent> {
        self.pending
            .lock()
            .map(|mut p| std::mem::take(&mut p.events))
            .unwrap_or_default()
    }

    /// Number of columns.
    #[must_use]
    pub fn cols(&self) -> usize {
        self.term.columns()
    }

    /// Number of visible rows.
    #[must_use]
    pub fn rows(&self) -> usize {
        self.term.screen_lines()
    }

    /// Lines in the scrollback, above the screen.
    #[must_use]
    pub fn history_size(&self) -> usize {
        self.term.grid().history_size()
    }

    /// Scroll the view by `lines` (positive = back into history).
    pub fn scroll(&mut self, lines: i32) {
        self.term.scroll_display(Scroll::Delta(lines));
    }

    /// Scroll the view back to the live screen.
    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    /// Cursor position as (row, column), 0-based, on the live screen.
    #[must_use]
    pub fn cursor(&self) -> (usize, usize) {
        let p = self.term.grid().cursor.point;
        (usize::try_from(p.line.0).unwrap_or(0), p.column.0)
    }

    /// The currently visible lines as text, trailing spaces removed.
    /// Wide characters appear once; combining characters are kept.
    #[must_use]
    pub fn screen_lines(&self) -> Vec<String> {
        let grid = self.term.grid();
        let offset = i32::try_from(grid.display_offset()).unwrap_or(i32::MAX);
        let cols = grid.columns();
        (0..grid.screen_lines())
            .map(|row| {
                let line = Line(i32::try_from(row).unwrap_or(i32::MAX) - offset);
                let cells = &grid[line];
                let mut s = String::with_capacity(cols);
                for col in 0..cols {
                    let cell = &cells[Column(col)];
                    if cell
                        .flags
                        .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                    {
                        continue;
                    }
                    s.push(cell.c);
                    if let Some(extra) = cell.zerowidth() {
                        s.extend(extra.iter());
                    }
                }
                s.truncate(s.trim_end().len());
                s
            })
            .collect()
    }

    /// Everything the terminal holds, scrollback first, as text: one
    /// entry per logical line (rows the terminal wrapped are joined),
    /// trailing spaces and trailing empty lines removed. Wide characters
    /// appear once; combining characters are kept. On the alternate
    /// screen (full-screen programs) this is that screen only, as there
    /// is no scrollback there.
    #[must_use]
    pub fn all_text_lines(&self) -> Vec<String> {
        let grid = self.term.grid();
        let cols = grid.columns();
        let history = i32::try_from(grid.history_size()).unwrap_or(i32::MAX);
        let rows = i32::try_from(grid.screen_lines()).unwrap_or(i32::MAX);
        let mut out: Vec<String> = Vec::new();
        let mut joining = false;
        for l in -history..rows {
            let cells = &grid[Line(l)];
            let mut s = String::with_capacity(cols);
            for col in 0..cols {
                let cell = &cells[Column(col)];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                s.push(cell.c);
                if let Some(extra) = cell.zerowidth() {
                    s.extend(extra.iter());
                }
            }
            let wraps = cols > 0 && cells[Column(cols - 1)].flags.contains(Flags::WRAPLINE);
            if !wraps {
                s.truncate(s.trim_end().len());
            }
            match out.last_mut() {
                Some(last) if joining => last.push_str(&s),
                _ => out.push(s),
            }
            joining = wraps;
        }
        while out.last().is_some_and(String::is_empty) {
            out.pop();
        }
        out
    }

    /// The visible lines joined with `\n`, trailing empty lines removed.
    #[must_use]
    pub fn screen_text(&self) -> String {
        let mut lines = self.screen_lines();
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines.join("\n")
    }

    /// The underlying `alacritty_terminal` state, for renderers.
    #[must_use]
    pub fn term(&self) -> &Term<Listener> {
        &self.term
    }
}

fn size(cols: u16, rows: u16) -> Size {
    Size {
        cols: usize::from(cols.max(1)),
        rows: usize::from(rows.max(1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alacritty_terminal::term::TermMode;
    use alacritty_terminal::vte::ansi::{Color, NamedColor, Rgb};

    fn term(cols: u16, rows: u16) -> Terminal {
        Terminal::new(cols, rows, TerminalSettings::default())
    }

    #[test]
    fn turning_one_mouse_mode_off_turns_them_all_off() {
        let mut t = term(10, 3);
        // As htop: clicks and motion, SGR; then off by clicks only, split
        // over two reads.
        t.advance(b"\x1b[?1000h\x1b[?1003h\x1b[?1006h");
        assert!(t.term().mode().intersects(TermMode::MOUSE_MODE));
        t.advance(b"\x1b[?1006;10");
        t.advance(b"00l");
        assert!(!t.term().mode().intersects(TermMode::MOUSE_MODE));
        assert!(!t.term().mode().contains(TermMode::SGR_MOUSE));
        // Turned on again after, in the same read: on.
        t.advance(b"\x1b[?1000lx\x1b[?1002h");
        assert!(t.term().mode().contains(TermMode::MOUSE_DRAG));
        // Other modes off leave the mouse alone.
        t.advance(b"\x1b[?1049l\x1b[?25l");
        assert!(t.term().mode().contains(TermMode::MOUSE_DRAG));
    }

    #[test]
    fn all_text_lines_has_the_scrollback_and_joins_wrapped_rows() {
        let mut t = term(10, 3);
        t.advance(b"one\r\ntwo\r\nthree\r\n0123456789abcdef\r\nlast");
        assert_eq!(
            t.all_text_lines(),
            ["one", "two", "three", "0123456789abcdef", "last"]
        );
        // The view scrolled back does not change it.
        t.scroll(2);
        assert_eq!(t.all_text_lines().len(), 5);
    }

    #[test]
    fn plain_text_and_newlines() {
        let mut t = term(20, 5);
        t.advance(b"hello\r\nworld");
        assert_eq!(t.screen_lines()[..2], ["hello", "world"]);
        assert_eq!(t.cursor(), (1, 5));
        assert_eq!(t.screen_text(), "hello\nworld");
    }

    #[test]
    fn cursor_movement_and_erase() {
        let mut t = term(20, 5);
        t.advance(b"abcdef\x1b[3D\x1b[KX\x1b[3;5HY");
        assert_eq!(t.screen_lines()[0], "abcX");
        assert_eq!(t.screen_lines()[2], "    Y");
    }

    #[test]
    fn wide_and_combining_characters() {
        let mut t = term(10, 2);
        t.advance("你好e\u{301}".as_bytes());
        assert_eq!(t.screen_lines()[0], "你好e\u{301}");
        assert_eq!(t.cursor(), (0, 5));
    }

    #[test]
    fn colours_256_and_truecolour() {
        let mut t = term(10, 2);
        t.advance(b"\x1b[38;5;196mA\x1b[38;2;1;2;3mB\x1b[31mC\x1b[0m");
        let row = &t.term().grid()[Line(0)];
        assert_eq!(row[Column(0)].fg, Color::Indexed(196));
        assert_eq!(row[Column(1)].fg, Color::Spec(Rgb { r: 1, g: 2, b: 3 }));
        assert_eq!(row[Column(2)].fg, Color::Named(NamedColor::Red));
    }

    #[test]
    fn scrollback() {
        let mut t = term(10, 3);
        for i in 0..10 {
            t.advance(format!("line{i}\r\n").as_bytes());
        }
        assert!(t.history_size() >= 7);
        assert_eq!(t.screen_lines()[0], "line8");
        t.scroll(2);
        assert_eq!(t.screen_lines()[0], "line6");
        t.scroll_to_bottom();
        assert_eq!(t.screen_lines()[0], "line8");
    }

    #[test]
    fn resize_reflows_screen() {
        let mut t = term(10, 3);
        t.advance(b"abc");
        t.resize(40, 10);
        assert_eq!((t.cols(), t.rows()), (40, 10));
        assert_eq!(t.screen_lines()[0], "abc");
    }

    #[test]
    fn answers_device_status_queries() {
        let mut t = term(10, 3);
        t.advance(b"ab\x1b[6n");
        assert_eq!(t.take_responses(), b"\x1b[1;3R");
        assert!(t.take_responses().is_empty());
        t.advance(b"\x1b[c");
        assert!(!t.take_responses().is_empty());
    }

    #[test]
    fn titles_are_sanitised() {
        let mut t = term(10, 3);
        t.advance("\x1b]2;evil\u{202E}title\x07".as_bytes());
        assert_eq!(
            t.take_events(),
            vec![TerminalEvent::Title("eviltitle".into())]
        );

        let mut t = Terminal::new(10, 3, TerminalSettings::default().with_title_change(false));
        t.advance(b"\x1b]2;ignored\x07");
        assert!(t.take_events().is_empty());
    }

    #[test]
    fn clipboard_write_is_off_by_default() {
        // OSC 52 with base64("secret").
        let osc52 = b"\x1b]52;c;c2VjcmV0\x07";
        let mut t = term(10, 3);
        t.advance(osc52);
        assert!(t.take_events().is_empty());

        let mut t = Terminal::new(
            10,
            3,
            TerminalSettings::default().with_clipboard_write(true),
        );
        t.advance(osc52);
        assert_eq!(
            t.take_events(),
            vec![TerminalEvent::ClipboardWrite("secret".into())]
        );
    }

    #[test]
    fn clipboard_read_is_never_answered() {
        let mut t = Terminal::new(
            10,
            3,
            TerminalSettings::default().with_clipboard_write(true),
        );
        t.advance(b"\x1b]52;c;?\x07");
        assert!(t.take_responses().is_empty());
    }

    #[test]
    fn bracketed_paste_and_mouse_modes_are_tracked() {
        use alacritty_terminal::term::TermMode;
        let mut t = term(10, 3);
        t.advance(b"\x1b[?2004h\x1b[?1000h\x1b[?1006h");
        let mode = *t.term().mode();
        assert!(mode.contains(TermMode::BRACKETED_PASTE));
        assert!(mode.contains(TermMode::MOUSE_REPORT_CLICK));
        assert!(mode.contains(TermMode::SGR_MOUSE));
    }
}
