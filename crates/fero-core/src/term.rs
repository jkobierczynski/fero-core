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
use alacritty_terminal::term::{Config, Osc52, Term, TermMode};
use alacritty_terminal::vte::ansi::{Handler, KeyboardModes, NamedPrivateMode, Processor};

use crate::sanitize;

mod input;
pub use input::{InputLine, InputMark};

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
    /// Programs may turn on the kitty keyboard protocol (`CSI > flags u`).
    /// Off by default. Only its first level, "disambiguate escape codes",
    /// is reported back as on; the UI encodes the keys
    /// ([`TermMode::DISAMBIGUATE_ESC_CODES`]).
    pub kitty_keyboard: bool,
}

impl Default for TerminalSettings {
    fn default() -> Self {
        Self {
            scrollback_lines: 10_000,
            allow_clipboard_write: false,
            allow_title_change: true,
            kitty_keyboard: false,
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

    /// Let programs turn on the kitty keyboard protocol.
    #[must_use]
    pub fn with_kitty_keyboard(mut self, on: bool) -> Self {
        self.kitty_keyboard = on;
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
            Event::PtyWrite(s) => p.responses.extend_from_slice(keyboard_report(s).as_bytes()),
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
    alt_switch: AltSwitch,
    /// Long lines wrap onto the next row (the default). Off, the main
    /// screen's grid is [`NO_WRAP_COLS`] wide (the server is still told
    /// the view's width) and auto-wrap is held off there, so a long line
    /// stays one row that the view scrolls across. Full-screen programs
    /// on the alternate screen get a grid as wide as the view and the
    /// wrapping they ask for.
    wrap: bool,
    /// Auto-wrap is off because `wrap` is, not because the server turned
    /// it off: it goes back on with `wrap` or the alternate screen.
    wrap_held: bool,
    /// The view's width in cells, which the server is told; the grid is
    /// wider while wrapping is off.
    view_cols: usize,
    /// How many columns the view is scrolled right (wrapping off only).
    hscroll: usize,
    /// How many times output was fed in ([`Self::output_count`]).
    fed: u64,
    /// The settings the emulator was made with; `kitty_keyboard` changes.
    settings: TerminalSettings,
    /// Keeps the kitty keyboard mode stacks clear of the depth where
    /// `alacritty_terminal` panics.
    pushes: PushGuard,
}

/// How wide a line can get with wrapping off: the rest is cut. Each line
/// of the scrollback then takes this many cells.
pub const NO_WRAP_COLS: usize = 512;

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

/// Finds the sequences that switch to or from the alternate screen
/// (`CSI ? 1049 h` and kin), so the grid can take the screen's width
/// before the text after them is written. Tracked across reads.
#[derive(Debug, Default)]
struct AltSwitch {
    state: u8,
    param: u32,
    hit: bool,
}

impl AltSwitch {
    /// Feed one byte; `true` right after a sequence that switches screens.
    fn feed(&mut self, b: u8) -> bool {
        let alt = |p: u32| matches!(p, 47 | 1047 | 1049);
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
                self.hit |= alt(self.param);
                self.param = 0;
            }
            (3, b'h' | b'l') => {
                self.state = 0;
                return self.hit || alt(self.param);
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
        let config = config(&settings);
        let listener = Listener {
            pending: pending.clone(),
            settings: settings.clone(),
        };
        let size = size(cols, rows);
        let term = Term::new(config, &size, listener);
        Self {
            term,
            parser: Processor::new(),
            pending,
            mouse_off: MouseOff::default(),
            alt_switch: AltSwitch::default(),
            wrap: true,
            wrap_held: false,
            view_cols: size.cols,
            hscroll: 0,
            fed: 0,
            settings,
            pushes: PushGuard::default(),
        }
    }

    /// Whether programs may turn on the kitty keyboard protocol.
    #[must_use]
    pub fn kitty_keyboard(&self) -> bool {
        self.settings.kitty_keyboard
    }

    /// Lets programs turn on the kitty keyboard protocol, or not. Turning
    /// it off ends it for a program that had it on.
    pub fn set_kitty_keyboard(&mut self, on: bool) {
        if on == self.settings.kitty_keyboard {
            return;
        }
        self.settings.kitty_keyboard = on;
        self.set_config();
        self.pushes.depth = 0;
    }

    /// Gives the emulator `self.settings` again, without the title event
    /// that brings.
    fn set_config(&mut self) {
        let queued = self.pending.lock().map(|p| p.events.len()).unwrap_or(0);
        self.term.set_options(config(&self.settings));
        if let Ok(mut p) = self.pending.lock() {
            p.events.truncate(queued);
        }
    }

    /// Empties both kitty keyboard mode stacks (the main and the
    /// alternate screen's), then puts the mode in force back as the only
    /// entry, so a program that pops it after gets the keys it expects.
    /// Only output that pushed thousands of modes without popping them
    /// gets here.
    fn shorten_keyboard_stacks(&mut self) {
        let top = keyboard_modes(*self.term.mode());
        for on in [false, true] {
            self.settings.kitty_keyboard = on;
            self.set_config();
        }
        self.pushes.depth = 0;
        if !top.is_empty() {
            self.term.push_keyboard_mode(top);
            self.pushes.depth = 1;
        }
    }

    /// Whether long lines wrap onto the next row (on unless
    /// [`Self::set_wrap`] turned it off).
    #[must_use]
    pub fn wraps(&self) -> bool {
        self.wrap
    }

    /// Turn wrapping long lines on or off. Off, a line longer than the
    /// view stays one row (up to [`NO_WRAP_COLS`] cells), which
    /// [`Self::scroll_columns`] moves across; lines wrapped before are
    /// joined again. On again, long lines wrap. The server is told the
    /// view's width either way ([`Self::cols`]).
    pub fn set_wrap(&mut self, on: bool) {
        if self.wrap != on {
            self.wrap = on;
            self.fit_grid();
        }
    }

    /// How wide the grid should be now: wider than the view only while
    /// wrapping is off and the main screen is up.
    fn grid_cols(&self) -> usize {
        if self.wrap || self.term.mode().contains(TermMode::ALT_SCREEN) {
            self.view_cols
        } else {
            self.view_cols.max(NO_WRAP_COLS)
        }
    }

    /// Size the grid for the wrap setting and the screen up, and keep
    /// auto-wrap off while wrapping is off on the main screen (putting it
    /// back on after, if it was held off here). Lines reflow as on any
    /// resize.
    fn fit_grid(&mut self) {
        let cols = self.grid_cols();
        if cols != self.term.columns() {
            let rows = self.term.screen_lines();
            self.term.resize(Size { cols, rows });
        }
        let wrapping = self.term.mode().contains(TermMode::LINE_WRAP);
        if cols > self.view_cols {
            // Held off here only if it was on: a server that turned it off
            // itself keeps it off after.
            if wrapping {
                self.term
                    .unset_private_mode(NamedPrivateMode::LineWrap.into());
                self.wrap_held = true;
            }
        } else if self.wrap_held {
            self.wrap_held = false;
            if !wrapping {
                self.term
                    .set_private_mode(NamedPrivateMode::LineWrap.into());
            }
        }
        self.hscroll = self.hscroll.min(cols - self.view_cols);
    }

    /// How far the view is scrolled right, in columns (0 unless wrapping
    /// is off).
    #[must_use]
    pub fn hscroll(&self) -> usize {
        self.hscroll
    }

    /// How wide the grid is: [`Self::cols`], or [`NO_WRAP_COLS`] while
    /// wrapping is off on the main screen. Grid positions (selections,
    /// search matches, the cursor) are in these columns.
    #[must_use]
    pub fn grid_columns(&self) -> usize {
        self.term.columns()
    }

    /// How wide the lines in view are, in columns: at least the view's
    /// width, and wider only while wrapping is off and a line in view (or
    /// the view itself) reaches past its right edge.
    #[must_use]
    pub fn line_width(&self) -> usize {
        let cols = self.term.columns();
        if cols <= self.view_cols {
            return self.view_cols;
        }
        let grid = self.term.grid();
        let offset = i32::try_from(grid.display_offset()).unwrap_or(0);
        let mut widest = self.view_cols.max(self.hscroll + self.view_cols);
        for y in 0..grid.screen_lines() {
            let Ok(y) = i32::try_from(y) else { break };
            let row = &grid[Line(y - offset)];
            if let Some(end) = (widest..cols).rev().find(|&x| !is_blank(&row[Column(x)])) {
                widest = end + 1;
            }
        }
        widest.min(cols)
    }

    /// Scroll the view `cols` columns right (left when negative), within
    /// the lines in view. Does nothing while long lines wrap.
    pub fn scroll_columns(&mut self, cols: i32) {
        let room = self.line_width() - self.view_cols;
        let to = i64::try_from(self.hscroll).unwrap_or(0) + i64::from(cols);
        self.hscroll = usize::try_from(to.max(0)).unwrap_or(0).min(room);
    }

    /// Scroll the view right to column `col` (as far as the lines go).
    pub fn set_hscroll(&mut self, col: usize) {
        let room = self.line_width() - self.view_cols;
        self.hscroll = col.min(room);
    }

    /// Scroll the view across so that grid column `col` shows, if it does
    /// not (a search match, a selection).
    pub fn reveal_column(&mut self, col: usize) {
        if col < self.hscroll {
            self.hscroll = col;
        } else if col >= self.hscroll + self.view_cols {
            self.hscroll = col + 1 - self.view_cols;
        }
        self.hscroll = self
            .hscroll
            .min(self.term.columns().saturating_sub(self.view_cols));
    }

    /// Scroll the view across to the cursor, for typing: back to the left
    /// edge when the cursor fits there.
    pub fn reveal_cursor(&mut self) {
        if self.hscroll == 0 {
            return;
        }
        let col = self.term.grid().cursor.point.column.0;
        if col < self.view_cols {
            self.hscroll = 0;
        } else {
            self.reveal_column(col);
        }
    }

    /// Process output from the server.
    pub fn advance(&mut self, bytes: &[u8]) {
        self.fed = self.fed.wrapping_add(1);
        if !self.settings.kitty_keyboard {
            self.feed(bytes);
            return;
        }
        // Near the limit, each push onto the kitty keyboard stack is fed
        // on its own, see [`PushGuard`].
        let mut from = 0;
        for at in self.pushes.scan(bytes) {
            if let Some(piece) = bytes.get(from..at) {
                self.feed(piece);
            }
            from = at;
            if self.pushes.depth >= PushGuard::LIMIT {
                self.shorten_keyboard_stacks();
            }
            self.pushes.depth += 1;
        }
        if let Some(rest) = bytes.get(from..) {
            self.feed(rest);
        }
    }

    /// Hands output to the emulator.
    fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut from = 0;
        for (i, b) in bytes.iter().enumerate() {
            let mouse_off = self.mouse_off.feed(*b);
            let switched = self.alt_switch.feed(*b) && !self.wrap;
            if mouse_off || switched {
                self.parser.advance(&mut self.term, &bytes[from..=i]);
                from = i + 1;
            }
            if mouse_off {
                self.parser.advance(&mut self.term, ALL_MOUSE_OFF);
            }
            if switched {
                // Word wrap off: the alternate screen gets the view's width
                // (and auto-wrap) before what is written on it, the main
                // screen its wide grid back.
                self.fit_grid();
            }
        }
        self.parser.advance(&mut self.term, &bytes[from..]);
        // Anything else that changed screens (a reset): fit again.
        if !self.wrap {
            self.fit_grid();
        }
    }

    /// Resize the screen. Send the new size to the server too
    /// ([`crate::ssh::Channel::resize`]).
    pub fn resize(&mut self, cols: u16, rows: u16) {
        let size = size(cols, rows);
        self.view_cols = size.cols;
        self.term.resize(Size {
            cols: self.grid_cols(),
            rows: size.rows,
        });
        self.fit_grid();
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

    /// Number of columns in view, as the server is told them (the grid
    /// is wider while wrapping is off: [`Self::grid_columns`]).
    #[must_use]
    pub fn cols(&self) -> usize {
        self.view_cols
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

    /// Forget the scrollback (the screen stays), as `CSI 3 J` does.
    pub fn clear_scrollback(&mut self) {
        self.term.grid_mut().clear_history();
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

/// An empty cell: a space or nothing, on the default background.
fn is_blank(cell: &alacritty_terminal::term::cell::Cell) -> bool {
    use alacritty_terminal::vte::ansi::{Color, NamedColor};
    (cell.c == ' ' || cell.c == '\0')
        && cell.bg == Color::Named(NamedColor::Background)
        && !cell
            .flags
            .intersects(Flags::INVERSE | Flags::ALL_UNDERLINES | Flags::STRIKEOUT)
}

/// The emulator's options from `settings`.
fn config(settings: &TerminalSettings) -> Config {
    Config {
        scrolling_history: settings.scrollback_lines,
        osc52: if settings.allow_clipboard_write {
            Osc52::OnlyCopy
        } else {
            Osc52::Disabled
        },
        // Programs may turn it on (`CSI > flags u`) when this is set.
        kitty_keyboard: settings.kitty_keyboard,
        ..Config::default()
    }
}

/// The kitty keyboard modes in force in `mode`.
fn keyboard_modes(mode: TermMode) -> KeyboardModes {
    let mut out = KeyboardModes::NO_MODE;
    for (term, keys) in [
        (
            TermMode::DISAMBIGUATE_ESC_CODES,
            KeyboardModes::DISAMBIGUATE_ESC_CODES,
        ),
        (
            TermMode::REPORT_EVENT_TYPES,
            KeyboardModes::REPORT_EVENT_TYPES,
        ),
        (
            TermMode::REPORT_ALTERNATE_KEYS,
            KeyboardModes::REPORT_ALTERNATE_KEYS,
        ),
        (
            TermMode::REPORT_ALL_KEYS_AS_ESC,
            KeyboardModes::REPORT_ALL_KEYS_AS_ESC,
        ),
        (
            TermMode::REPORT_ASSOCIATED_TEXT,
            KeyboardModes::REPORT_ASSOCIATED_TEXT,
        ),
    ] {
        if mode.contains(term) {
            out |= keys;
        }
    }
    out
}

/// The answer to `CSI ? u` (which kitty keyboard modes are on) with only
/// the first level kept: the other levels are not what the UI sends, so a
/// program asking must not think they are on. Other replies pass as they
/// are.
fn keyboard_report(text: String) -> String {
    let flags = text
        .strip_prefix("\x1b[?")
        .and_then(|t| t.strip_suffix('u'))
        .filter(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|f| f.parse::<u32>().ok());
    match flags {
        Some(flags) => format!("\x1b[?{}u", flags & 1),
        None => text,
    }
}

/// Counts the pushes onto the kitty keyboard mode stack (`CSI > flags u`)
/// in the server's output. `alacritty_terminal` 0.26 panics on a push once
/// a stack holds 4096 modes (it trims the title stack instead of the
/// keyboard one), so a server could close the program with a few
/// kilobytes of output. Every mode on either stack (the main screen's and
/// the alternate one's) came from a push since they were last emptied, so
/// the pushes counted since then are always at least as many as either
/// stack holds, whatever pops, screen switches and resets did. When the
/// count gets near the limit, [`Terminal`] empties the stacks and keeps
/// the mode in force (as FeroSSH's terminal does).
///
/// Pops are not counted: which stack a pop shortens cannot be known
/// without mirroring the emulator, and a count that is too low would let
/// the panic through. So the stacks are also emptied after 4000 pushes
/// that were popped again, and a mode saved beneath the one in force then
/// is lost: the program beneath gets xterm's keys until it pushes again.
/// A program pushes once when it starts, so this takes thousands of
/// programs started in one terminal.
struct PushGuard {
    parser: alacritty_terminal::vte::Parser,
    /// Pushes since the stacks were last emptied.
    depth: usize,
}

impl Default for PushGuard {
    fn default() -> Self {
        Self {
            parser: alacritty_terminal::vte::Parser::new(),
            depth: 0,
        }
    }
}

impl PushGuard {
    /// The count at which the stacks are emptied, below the emulator's 4096.
    const LIMIT: usize = 4000;

    /// Looks at the next output. Far from the limit it only counts; near
    /// it, it returns where each push ends (just past its final byte) for
    /// [`Terminal::advance`] to count it there, emptying the stacks first
    /// when needed.
    fn scan(&mut self, bytes: &[u8]) -> Vec<usize> {
        let mut count = PushCount(0);
        // A push takes four bytes at least, and one may have started in
        // the output before.
        if self.depth + bytes.len() / 4 + 1 < Self::LIMIT {
            self.parser.advance(&mut count, bytes);
            self.depth += count.0;
            return Vec::new();
        }
        let mut ends = Vec::new();
        for (at, byte) in bytes.iter().enumerate() {
            self.parser.advance(&mut count, std::slice::from_ref(byte));
            if count.0 > 0 {
                count.0 = 0;
                ends.push(at + 1);
            }
        }
        ends
    }
}

struct PushCount(usize);

impl alacritty_terminal::vte::Perform for PushCount {
    fn csi_dispatch(
        &mut self,
        _params: &alacritty_terminal::vte::Params,
        intermediates: &[u8],
        _ignore: bool,
        action: char,
    ) {
        if action == 'u' && intermediates.first() == Some(&b'>') {
            self.0 += 1;
        }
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
    fn clears_the_scrollback_but_not_the_screen() {
        let mut t = Terminal::new(10, 3, TerminalSettings::default());
        for i in 0..10 {
            t.advance(format!("line{i}\r\n").as_bytes());
        }
        assert!(t.history_size() > 0);
        t.clear_scrollback();
        assert_eq!(t.history_size(), 0);
        assert_eq!(t.screen_lines()[0], "line8");
    }

    #[test]
    fn word_wrap_off_keeps_long_lines_on_one_row() {
        let mut t = term(20, 5);
        t.advance(b"one\r\n");
        t.advance(&[b'x'; 50]);
        t.advance(b"\r\nend");
        // Wrapped: 50 x's take three rows.
        assert_eq!(t.screen_lines()[1].len(), 20);
        assert_eq!(t.screen_lines()[4], "end");
        assert_eq!(t.line_width(), 20);
        t.set_wrap(false);
        assert!(!t.wraps());
        // The server still sees 20 columns; the grid is wider.
        assert_eq!(t.cols(), 20);
        assert_eq!(t.grid_columns(), NO_WRAP_COLS);
        let lines = t.screen_lines();
        let x = lines.iter().position(|l| l.starts_with('x')).unwrap();
        assert_eq!(lines[x].len(), 50, "joined again: {lines:?}");
        assert_eq!(lines[x + 1], "end");
        assert_eq!(t.line_width(), 50);
        // New long lines stay one row too.
        t.advance(b"\r\n");
        t.advance(&[b'y'; 30]);
        let lines = t.screen_lines();
        assert!(
            lines.iter().any(|l| l.len() == 30 && l.starts_with('y')),
            "{lines:?}"
        );
        // Scrolling across stops at the widest line in view.
        t.scroll_columns(100);
        assert_eq!(t.hscroll(), 30);
        t.scroll_columns(-10);
        assert_eq!(t.hscroll(), 20);
        // Typing at the cursor (column 30) brings it into view.
        t.reveal_cursor();
        assert_eq!(t.hscroll(), 20, "in view already");
        t.set_hscroll(5);
        t.reveal_cursor();
        assert_eq!(t.hscroll(), 11);
        t.set_hscroll(0);
        assert_eq!(t.hscroll(), 0);
        // Resizing keeps it off; on again, long lines wrap again.
        t.resize(25, 5);
        assert_eq!((t.cols(), t.grid_columns()), (25, NO_WRAP_COLS));
        t.set_wrap(true);
        assert_eq!(t.grid_columns(), 25);
        assert_eq!(t.hscroll(), 0);
        assert!(t.screen_lines().iter().all(|l| l.len() <= 25));
        assert!(t.term().mode().contains(TermMode::LINE_WRAP));
    }

    #[test]
    fn full_screen_programs_get_the_view_width() {
        let mut t = term(20, 5);
        t.set_wrap(false);
        assert!(!t.term().mode().contains(TermMode::LINE_WRAP));
        // The text in the same read as the switch wraps at the view's width.
        let mut bytes = b"\x1b[?1049h".to_vec();
        bytes.extend([b'z'; 25]);
        t.advance(&bytes);
        assert_eq!(t.grid_columns(), 20);
        assert!(t.term().mode().contains(TermMode::LINE_WRAP));
        assert_eq!(t.screen_lines()[0].len(), 20);
        assert_eq!(t.screen_lines()[1], "zzzzz");
        t.advance(b"\x1b[?1049l");
        assert_eq!(t.grid_columns(), NO_WRAP_COLS);
        assert!(!t.term().mode().contains(TermMode::LINE_WRAP));
        // A server that turned auto-wrap off itself keeps it off.
        let mut t = term(20, 5);
        t.advance(b"\x1b[?7l");
        t.set_wrap(false);
        t.set_wrap(true);
        assert!(!t.term().mode().contains(TermMode::LINE_WRAP));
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

    fn kitty() -> Terminal {
        Terminal::new(
            80,
            24,
            TerminalSettings::default().with_kitty_keyboard(true),
        )
    }

    #[test]
    fn kitty_keyboard_is_off_unless_allowed() {
        let mut t = term(80, 24);
        t.advance(b"\x1b[>1u");
        assert!(!t.term().mode().contains(TermMode::DISAMBIGUATE_ESC_CODES));
        t.advance(b"\x1b[?u");
        assert!(t.take_responses().is_empty());
    }

    #[test]
    fn kitty_keyboard_push_pop_and_report() {
        let mut t = kitty();
        t.advance(b"\x1b[>1u");
        assert!(t.term().mode().contains(TermMode::DISAMBIGUATE_ESC_CODES));
        // Only the first level is reported, whatever was asked for.
        t.advance(b"\x1b[>31u\x1b[?u");
        assert_eq!(t.take_responses(), b"\x1b[?1u");
        t.advance(b"\x1b[<2u");
        assert!(!t.term().mode().contains(TermMode::DISAMBIGUATE_ESC_CODES));
    }

    #[test]
    fn turning_kitty_keyboard_off_ends_it() {
        let mut t = kitty();
        t.advance(b"\x1b]2;title\x07\x1b[>1u");
        let _ = t.take_events();
        t.set_kitty_keyboard(false);
        assert!(!t.term().mode().contains(TermMode::DISAMBIGUATE_ESC_CODES));
        // Changing it says nothing about the title.
        assert!(t.take_events().is_empty());
        t.set_kitty_keyboard(true);
        t.advance(b"\x1b[>1u");
        assert!(t.term().mode().contains(TermMode::DISAMBIGUATE_ESC_CODES));
    }

    #[test]
    fn endless_kitty_keyboard_pushes_do_not_panic() {
        let mut t = kitty();
        // At once and a byte at a time, on both screens.
        t.advance(&b"\x1b[>1u".repeat(10_000));
        t.advance(b"\x1b[?1049h");
        for b in b"\x1b[>1u".repeat(5_000) {
            t.advance(&[b]);
        }
        assert!(t.term().mode().contains(TermMode::DISAMBIGUATE_ESC_CODES));
        t.advance(b"\x1b[?1049l");
        t.advance(&b"\x1b[>1u\x1b[<u\x1b[>1u".repeat(5_000));
        assert!(t.term().mode().contains(TermMode::DISAMBIGUATE_ESC_CODES));
        // The mode in force survives emptying the stacks: one pop ends it.
        t.advance(b"\x1b[<1u");
    }
}
