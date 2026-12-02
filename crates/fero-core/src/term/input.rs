// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Reading the command line being typed off the screen (ported from
//! FeroSSH's terminal): where typing started ([`InputMark`]: the cursor
//! and the prompt before it), and what was typed since ([`InputLine`]),
//! rows it wrapped onto included and a right-hand prompt left out. Only
//! the screen is read, so whatever the host does not echo (a password)
//! is never seen. For command suggestions and history in the app.

use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::TermMode;
use alacritty_terminal::term::cell::Flags;

use super::{Terminal, is_blank};

/// Where typing on a command line started: from [`Terminal::input_mark`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputMark {
    /// The row, counted from the oldest line kept.
    line: usize,
    col: usize,
    /// The text before the mark on its row.
    prompt: String,
    /// A right-hand prompt the row showed when the mark was made (what
    /// followed the cursor before anything was typed), or empty.
    right: String,
}

impl InputMark {
    /// The text before the mark on its row: the shell's prompt, or a
    /// program's question such as `Password: `.
    #[must_use]
    pub fn prompt(&self) -> &str {
        &self.prompt
    }
}

/// The command line typed since an [`InputMark`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InputLine {
    /// From the mark to the cursor.
    pub before: String,
    /// After the cursor, without a right-hand prompt at the row's end,
    /// trailing blanks dropped.
    pub after: String,
}

/// Where the command line ends on a row that goes on with a right-hand
/// prompt.
const INPUT_GAP: &str = "   ";

/// Blank cells a right-hand prompt may leave at the row's end (zsh leaves
/// one, `ZLE_RPROMPT_INDENT`).
const RIGHT_PROMPT_INDENT: usize = 2;

/// `text` (whole rows, to the right edge) without the right-hand prompt
/// `right` its row showed before typing started: when `text` ends with it,
/// after a gap of [`INPUT_GAP`], at the right edge. Only a prompt seen
/// there before typing is cut, so a gap inside a command (`echo "a   b"`)
/// stays, even when it ends at the edge.
fn without_right_prompt<'a>(text: &'a str, right: &str) -> &'a str {
    if right.is_empty() {
        return text;
    }
    let t = text.trim_end();
    if text.len() - t.len() > RIGHT_PROMPT_INDENT {
        return text;
    }
    match t.strip_suffix(right) {
        Some(head) if head.ends_with(INPUT_GAP) => head,
        _ => text,
    }
}

/// The longest command line [`Terminal::input_line`] follows, in
/// characters.
const MAX_INPUT_CHARS: usize = 1024;

/// The most rows a command line of [`MAX_INPUT_CHARS`] spans on rows of
/// `cols` columns, with the prompt: wide characters take two cells, and
/// one that does not fit at a row's end leaves that cell blank.
fn max_input_rows(cols: usize) -> usize {
    MAX_INPUT_CHARS / (cols / 2).max(1) + 2
}

impl Terminal {
    /// Where typing on the command line starts: the cursor, with the
    /// text before it on its row (the prompt). `None` while a full-screen
    /// program shows the alternate screen. Read the line typed since with
    /// [`Self::input_line`].
    #[must_use]
    pub fn input_mark(&self) -> Option<InputMark> {
        if self.term.mode().contains(TermMode::ALT_SCREEN) {
            return None;
        }
        let grid = self.term.grid();
        let at = grid.cursor.point;
        let col = at.column.0.min(grid.columns());
        Some(InputMark {
            line: self.absolute(at.line)?,
            col,
            prompt: self.row_text(at.line, 0, col),
            right: self
                .row_text(at.line, col, self.row_end(at.line))
                .trim()
                .to_owned(),
        })
    }

    /// The command line typed since `mark`: the text from the mark to the
    /// cursor, rows the line wrapped onto included, and what follows the
    /// cursor on it. When output moved the mark's row (Ctrl+L, a redrawn
    /// prompt), the mark follows a row that starts with the same prompt
    /// on the cursor's line. `None` on the alternate screen, or when the
    /// cursor is no longer on the mark's line.
    pub fn input_line(&self, mark: &mut InputMark) -> Option<InputLine> {
        if self.term.mode().contains(TermMode::ALT_SCREEN) {
            return None;
        }
        let grid = self.term.grid();
        let cursor = grid.cursor.point;
        let cols = grid.columns();
        // Rows the cursor's line wrapped from, nearest first.
        let mut starts = vec![cursor.line];
        let mut l = cursor.line;
        while l > grid.topmost_line()
            && grid[l - 1i32][Column(cols - 1)]
                .flags
                .contains(Flags::WRAPLINE)
            && starts.len() < max_input_rows(cols)
        {
            l -= 1i32;
            starts.push(l);
        }
        let kept = self
            .relative(mark.line)
            .filter(|l| self.row_text(*l, 0, mark.col) == mark.prompt);
        let start = match kept {
            Some(l) if starts.contains(&l) => l,
            // The prompt was drawn again elsewhere (Ctrl+L): find it on
            // the cursor's line.
            _ if mark.prompt.trim().is_empty() => return None,
            _ => starts
                .iter()
                .copied()
                .find(|l| self.row_text(*l, 0, mark.col) == mark.prompt)?,
        };
        mark.line = self.absolute(start)?;
        if start == cursor.line && cursor.column.0 < mark.col {
            return None;
        }
        // The cursor's column; past the last one when the next character
        // wraps.
        let cursor_col = if grid.cursor.input_needs_wrap {
            cols
        } else {
            cursor.column.0
        };
        let mut before = String::new();
        let mut line = start;
        let mut from = mark.col;
        while line < cursor.line {
            before.push_str(&self.row_text(line, from, cols));
            from = 0;
            line += 1i32;
        }
        before.push_str(&self.row_text(cursor.line, from, cursor_col));
        // What follows the cursor, up to a wide gap (a right-hand prompt).
        let mut rest = self.row_text(cursor.line, cursor_col, self.row_end(cursor.line));
        let mut l = cursor.line;
        while l < grid.bottommost_line()
            && grid[l][Column(cols - 1)].flags.contains(Flags::WRAPLINE)
        {
            l += 1i32;
            rest.push_str(&self.row_text(l, 0, self.row_end(l)));
        }
        Some(InputLine {
            before,
            after: without_right_prompt(&rest, &mark.right)
                .trim_end()
                .to_owned(),
        })
    }

    /// How many times output was fed in ([`Self::advance`]): a change
    /// means the host answered (echoed) what was typed before.
    #[must_use]
    pub fn output_count(&self) -> u64 {
        self.fed
    }

    /// Whether the cursor waits at the end of a full row: the next
    /// character goes on the next row, not where the cursor is drawn.
    #[must_use]
    pub fn wrap_pending(&self) -> bool {
        self.term.grid().cursor.input_needs_wrap
    }

    /// Whether the cursor is still on the line `mark` starts, where it
    /// started (no looking for the prompt elsewhere): after Enter, whether
    /// the host has answered yet.
    #[must_use]
    pub fn input_here(&self, mark: &InputMark) -> bool {
        if self.term.mode().contains(TermMode::ALT_SCREEN) {
            return false;
        }
        let grid = self.term.grid();
        let Some(start) = self
            .relative(mark.line)
            .filter(|l| self.row_text(*l, 0, mark.col) == mark.prompt)
        else {
            return false;
        };
        let cols = grid.columns();
        let mut l = grid.cursor.point.line;
        for _ in 0..max_input_rows(cols) {
            if l == start {
                return true;
            }
            if l <= grid.topmost_line()
                || !grid[l - 1i32][Column(cols - 1)]
                    .flags
                    .contains(Flags::WRAPLINE)
            {
                return false;
            }
            l -= 1i32;
        }
        false
    }

    /// The whole command line at `mark`, wherever the cursor is: from the
    /// mark to the end of the line (rows it wrapped onto included), up to
    /// a right-hand prompt. For reading a line once Enter moved past it.
    /// `None` on the alternate screen, when the mark's row no longer
    /// starts with its prompt, or for a line longer than any followed.
    #[must_use]
    pub fn input_text(&self, mark: &InputMark) -> Option<String> {
        if self.term.mode().contains(TermMode::ALT_SCREEN) {
            return None;
        }
        let grid = self.term.grid();
        let cols = grid.columns();
        let mut line = self.relative(mark.line)?;
        if self.row_text(line, 0, mark.col) != mark.prompt {
            return None;
        }
        let mut text = self.row_text(line, mark.col, self.row_end(line));
        let mut rows = 1;
        while line < grid.bottommost_line()
            && rows < max_input_rows(cols)
            && grid[line][Column(cols - 1)].flags.contains(Flags::WRAPLINE)
        {
            line += 1i32;
            rows += 1;
            text.push_str(&self.row_text(line, 0, self.row_end(line)));
        }
        // Longer than any command followed: not cut to a prefix.
        if line < grid.bottommost_line()
            && grid[line][Column(cols - 1)].flags.contains(Flags::WRAPLINE)
        {
            return None;
        }
        Some(
            without_right_prompt(&text, &mark.right)
                .trim_end()
                .to_owned(),
        )
    }

    /// Where row `line` ends for reading what follows the cursor: the
    /// grid's edge, or with word wrap off (a grid wider than the view)
    /// the view's edge when nothing is written past it, so a right-hand
    /// prompt the host drew at the view's edge is at the end.
    fn row_end(&self, line: Line) -> usize {
        let grid = self.term.grid();
        let cols = grid.columns();
        if self.view_cols >= cols || line < grid.topmost_line() || line > grid.bottommost_line() {
            return cols;
        }
        let row = &grid[line];
        if (self.view_cols..cols).all(|c| is_blank(&row[Column(c)])) {
            self.view_cols
        } else {
            cols
        }
    }

    /// The text of grid line `line` from column `from` to before `to`,
    /// wide-character spacers left out, tabs as spaces.
    fn row_text(&self, line: Line, from: usize, to: usize) -> String {
        let grid = self.term.grid();
        if line < grid.topmost_line() || line > grid.bottommost_line() {
            return String::new();
        }
        let row = &grid[line];
        let to = to.min(grid.columns());
        let mut text = String::new();
        for c in from..to {
            let cell = &row[Column(c)];
            if cell
                .flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            text.push(if cell.c == '\t' || cell.c.is_control() {
                ' '
            } else {
                cell.c
            });
            if let Some(extra) = cell.zerowidth() {
                text.extend(extra);
            }
        }
        text
    }

    /// A grid line counted from the oldest line kept, which stays put as
    /// output scrolls (until the history is full).
    fn absolute(&self, line: Line) -> Option<usize> {
        let history = i64::try_from(self.term.grid().history_size()).ok()?;
        usize::try_from(i64::from(line.0) + history).ok()
    }

    /// The grid line of an absolute line, if it is still kept.
    fn relative(&self, line: usize) -> Option<Line> {
        let grid = self.term.grid();
        let history = i64::try_from(grid.history_size()).ok()?;
        let l = i64::try_from(line).ok()? - history;
        let l = Line(i32::try_from(l).ok()?);
        (l >= grid.topmost_line() && l <= grid.bottommost_line()).then_some(l)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::TerminalSettings;
    use super::*;

    fn term(cols: u16, rows: u16) -> Terminal {
        Terminal::new(cols, rows, TerminalSettings::default())
    }

    #[test]
    fn input_line_reads_what_was_typed_after_the_prompt() {
        let mut t = term(20, 5);
        t.advance(b"total 0\r\nuser@h:~$ ");
        let mut mark = t.input_mark().unwrap();
        assert_eq!(mark.prompt(), "user@h:~$ ");
        t.advance(b"git st");
        let line = t.input_line(&mut mark).unwrap();
        assert_eq!(line.before, "git st");
        assert_eq!(line.after, "");
        // Left arrow: the cursor is inside the line.
        t.advance(b"\x08\x08");
        let line = t.input_line(&mut mark).unwrap();
        assert_eq!(line.before, "git ");
        assert_eq!(line.after, "st");
        // A line that wraps onto the next row.
        t.advance(b"\x1b[Kstatus --short --branch");
        let line = t.input_line(&mut mark).unwrap();
        assert_eq!(line.before, "git status --short --branch");
        // Output moves the cursor off the line.
        t.advance(b"\r\n## main\r\n");
        assert_eq!(t.input_line(&mut mark), None);
    }

    #[test]
    fn input_line_follows_a_prompt_redrawn_elsewhere() {
        let mut t = term(30, 6);
        t.advance(b"a\r\nb\r\n$ ");
        let mut mark = t.input_mark().unwrap();
        t.advance(b"ls -l");
        // Ctrl+L: the screen is cleared and the prompt drawn at the top.
        t.advance(b"\x1b[H\x1b[2J$ ls -l");
        assert_eq!(t.input_line(&mut mark).unwrap().before, "ls -l");
        t.advance(b"a");
        assert_eq!(t.input_line(&mut mark).unwrap().before, "ls -la");
    }

    #[test]
    fn input_line_stops_at_a_right_hand_prompt() {
        let mut t = term(40, 3);
        // zsh draws the right-hand prompt with the prompt, before typing.
        t.advance(b"% \x1b[34G[main]\x1b[3G");
        let mut mark = t.input_mark().unwrap();
        t.advance(b"make");
        let line = t.input_line(&mut mark).unwrap();
        assert_eq!(line.before, "make");
        assert_eq!(line.after, "");
    }

    #[test]
    fn a_right_hand_prompt_is_cut_with_word_wrap_off() {
        let mut t = term(40, 3);
        t.set_wrap(false);
        t.advance(b"% \x1b[34G[main]\x1b[3G");
        let mut mark = t.input_mark().unwrap();
        t.advance(b"make");
        assert_eq!(t.input_line(&mut mark).unwrap().after, "");
        t.advance(b"\r\n");
        assert_eq!(t.input_text(&mark).as_deref(), Some("make"));
    }

    #[test]
    fn input_mark_is_none_on_the_alternate_screen() {
        let mut t = term(20, 5);
        t.advance(b"$ ");
        let mut mark = t.input_mark().unwrap();
        t.advance(b"\x1b[?1049h");
        assert!(t.input_mark().is_none());
        assert_eq!(t.input_line(&mut mark), None);
    }

    #[test]
    fn input_text_reads_the_line_after_enter() {
        let mut t = term(20, 5);
        t.advance(b"$ ");
        let mark = t.input_mark().unwrap();
        t.advance(b"echo one two three four");
        t.advance(b"\r\none two three four\r\n$ ");
        assert_eq!(
            t.input_text(&mark).as_deref(),
            Some("echo one two three four")
        );
    }

    #[test]
    fn a_gap_inside_a_command_is_not_a_right_hand_prompt() {
        let mut t = term(40, 4);
        t.advance(b"$ ");
        let mut mark = t.input_mark().unwrap();
        t.advance(b"echo \"a   b\"");
        assert_eq!(t.input_line(&mut mark).unwrap().before, "echo \"a   b\"");
        // The cursor before the gap: text still follows it.
        t.advance(b"\x1b[5D");
        let line = t.input_line(&mut mark).unwrap();
        assert_eq!(line.after, "   b\"");
        t.advance(b"\r\na   b\r\n$ ");
        assert_eq!(t.input_text(&mark).as_deref(), Some("echo \"a   b\""));
    }

    #[test]
    fn a_gap_inside_a_command_at_the_edge_is_not_a_right_hand_prompt() {
        // `echo "a   b"` leaves two blank cells on a 16-column row.
        let mut t = term(16, 4);
        t.advance(b"$ ");
        let mut mark = t.input_mark().unwrap();
        t.advance(b"echo \"a   b\"");
        t.advance(b"\x1b[5D");
        let line = t.input_line(&mut mark).unwrap();
        assert_eq!(line.before, "echo \"a");
        assert_eq!(line.after, "   b\"");
        t.advance(b"\r\na   b\r\n$ ");
        assert_eq!(t.input_text(&mark).as_deref(), Some("echo \"a   b\""));
    }

    #[test]
    fn a_right_hand_prompt_one_cell_from_the_edge_is_cut() {
        let mut t = term(40, 3);
        // zsh's RPROMPT, one cell in from the edge.
        t.advance(b"% \x1b[34G[main]\x1b[3G");
        let mark = t.input_mark().unwrap();
        t.advance(b"make\r\n");
        assert_eq!(t.input_text(&mark).as_deref(), Some("make"));
    }

    #[test]
    fn input_line_follows_a_command_wrapped_over_many_rows() {
        // 350 characters on 20 columns: 18 rows.
        let mut t = term(20, 30);
        t.advance(b"$ ");
        let mut mark = t.input_mark().unwrap();
        let cmd = "x".repeat(350);
        t.advance(cmd.as_bytes());
        assert_eq!(t.input_line(&mut mark).unwrap().before, cmd);
        assert!(t.input_here(&mark));
        t.advance(b"\r\n$ ");
        assert!(!t.input_here(&mark));
        assert_eq!(t.input_text(&mark).as_deref(), Some(cmd.as_str()));
    }

    #[test]
    fn input_text_is_none_for_a_line_longer_than_any_kept() {
        let mut t = term(20, 200);
        t.advance(b"$ ");
        let mark = t.input_mark().unwrap();
        t.advance(b"echo safe");
        t.advance(" ".repeat(2200).as_bytes());
        t.advance(b"other\r\n$ ");
        assert_eq!(t.input_text(&mark), None);
    }

    #[test]
    fn input_line_follows_a_long_line_of_wide_characters() {
        // 550 double-width characters on 20 columns: 55 rows.
        let mut t = term(20, 80);
        t.advance(b"$ ");
        let mut mark = t.input_mark().unwrap();
        let cmd = "\u{754c}".repeat(550);
        t.advance(cmd.as_bytes());
        assert_eq!(t.input_line(&mut mark).unwrap().before, cmd);
        // An odd width leaves a blank cell at each row's end.
        let mut t = term(19, 130);
        t.advance(b"$ ");
        let mut mark = t.input_mark().unwrap();
        let cmd = "\u{754c}".repeat(1024);
        t.advance(cmd.as_bytes());
        assert_eq!(t.input_line(&mut mark).unwrap().before, cmd);
    }

    #[test]
    fn output_is_counted() {
        let mut t = term(20, 5);
        let n = t.output_count();
        t.advance(b"x");
        assert_eq!(t.output_count(), n + 1);
        assert!(!t.wrap_pending());
        t.advance(&[b'y'; 19]);
        assert!(t.wrap_pending());
    }
}
