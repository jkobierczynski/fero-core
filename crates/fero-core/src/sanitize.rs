// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Sanitising of untrusted strings that come from the server.
//!
//! Banners, keyboard-interactive prompts, disconnect messages and window
//! titles are attacker-controlled. Before they reach a dialog or a title bar
//! they must not be able to inject control sequences or reorder text with
//! Unicode bidi controls (for example to fake a fingerprint or a hostname).

/// Maximum length, in characters, of a single-line string after sanitising.
pub const MAX_SINGLE_LINE_CHARS: usize = 256;

/// Maximum length, in characters, of a multi-line string after sanitising.
pub const MAX_MULTI_LINE_CHARS: usize = 8192;

/// Returns `true` for characters that are never shown: C0/C1 controls, DEL,
/// bidi embedding/override/isolate controls and other invisible format
/// characters that can be used to spoof text.
fn is_dangerous(c: char) -> bool {
    matches!(c,
        '\u{0000}'..='\u{001F}'
        | '\u{007F}'..='\u{009F}'
        // Bidi marks, embeddings, overrides and isolates.
        | '\u{061C}'
        | '\u{200E}' | '\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2066}'..='\u{2069}'
        // Zero-width space/joiners are kept out except ZWJ (emoji sequences).
        | '\u{200B}' | '\u{200C}'
        | '\u{2028}' | '\u{2029}'
        | '\u{FEFF}'
        // Interlinear annotation and object replacement characters.
        | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// Sanitise a string for display on a single line (titles, prompts).
///
/// Newlines and tabs become spaces, other dangerous characters are removed,
/// and the result is cut to [`MAX_SINGLE_LINE_CHARS`] characters.
#[must_use]
pub fn single_line(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .filter(|&c| !is_dangerous(c))
        .take(MAX_SINGLE_LINE_CHARS)
        .collect()
}

/// Sanitise a string for display as a block of text (banners, instructions).
///
/// Keeps `\n` and turns tabs into spaces; `\r\n` becomes `\n`. Everything else
/// that is dangerous is removed and the result is cut to
/// [`MAX_MULTI_LINE_CHARS`] characters.
#[must_use]
pub fn multi_line(input: &str) -> String {
    input
        .chars()
        .map(|c| if c == '\t' { ' ' } else { c })
        .filter(|&c| c == '\n' || !is_dangerous(c))
        .take(MAX_MULTI_LINE_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_escape_sequences_and_controls() {
        assert_eq!(single_line("a\x1b]0;evil\x07b"), "a]0;evilb");
        assert_eq!(single_line("x\u{9b}31my"), "x31my");
        assert_eq!(single_line("tab\there\nnl"), "tab here nl");
    }

    #[test]
    fn strips_bidi_controls() {
        // "SHA256:abc" with an RLO trying to reverse what follows.
        assert_eq!(single_line("SHA256:\u{202E}cba"), "SHA256:cba");
        assert_eq!(single_line("\u{2066}x\u{2069}\u{200F}"), "x");
    }

    #[test]
    fn keeps_normal_unicode() {
        assert_eq!(single_line("Grüße 你好 👍🏽"), "Grüße 你好 👍🏽");
        // ZWJ is kept so emoji sequences survive.
        assert_eq!(single_line("👩\u{200D}💻"), "👩\u{200D}💻");
    }

    #[test]
    fn multi_line_keeps_newlines() {
        assert_eq!(multi_line("line1\r\nline2\x1b[2J"), "line1\nline2[2J");
    }

    #[test]
    fn length_is_capped() {
        let long = "a".repeat(10_000);
        assert_eq!(single_line(&long).chars().count(), MAX_SINGLE_LINE_CHARS);
        assert_eq!(multi_line(&long).chars().count(), MAX_MULTI_LINE_CHARS);
    }
}
