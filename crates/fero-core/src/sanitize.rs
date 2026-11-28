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

/// Names Windows refuses as file names (with or without an extension).
const WINDOWS_RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Turn a file name from the server into a safe name for a local file, or
/// `None` if nothing usable is left.
///
/// A malicious server can send names like `../../.bashrc`, `/etc/passwd`,
/// `C:\x` or names with control characters. The result is a single path
/// component on every OS: separators (`/`, `\`) and the characters Windows
/// forbids (`<>:"|?*`) become `_`, dangerous characters are removed,
/// trailing dots and spaces (stripped by Windows) are removed, `.` and `..`
/// are rejected, reserved Windows device names get a `_` prefix, and the
/// length is capped at 200 characters.
#[must_use]
pub fn local_file_name(name: &str) -> Option<String> {
    let mut out: String = name
        .chars()
        .filter(|&c| !is_dangerous(c))
        .map(|c| match c {
            '/' | '\\' | '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c => c,
        })
        .take(200)
        .collect();
    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
    }
    let out = out.trim_start().to_owned();
    if out.is_empty() || out == "." || out == ".." {
        return None;
    }
    let stem = out.split('.').next().unwrap_or("").to_ascii_uppercase();
    if WINDOWS_RESERVED.contains(&stem.as_str()) {
        return Some(format!("_{out}"));
    }
    Some(out)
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

    #[test]
    fn local_file_names_cannot_escape() {
        assert_eq!(local_file_name("report.pdf").as_deref(), Some("report.pdf"));
        assert_eq!(
            local_file_name("../../.bashrc").as_deref(),
            Some(".._.._.bashrc")
        );
        assert_eq!(
            local_file_name("/etc/passwd").as_deref(),
            Some("_etc_passwd")
        );
        assert_eq!(
            local_file_name("C:\\Windows\\x").as_deref(),
            Some("C__Windows_x")
        );
        assert_eq!(local_file_name(".."), None);
        assert_eq!(local_file_name("."), None);
        assert_eq!(local_file_name("..."), None);
        assert_eq!(local_file_name(""), None);
        assert_eq!(
            local_file_name("a\u{202E}gpj.exe").as_deref(),
            Some("agpj.exe")
        );
        assert_eq!(
            local_file_name("bad\nname\x1b[31m").as_deref(),
            Some("badname[31m")
        );
        assert_eq!(local_file_name("trailing. ").as_deref(), Some("trailing"));
        assert_eq!(local_file_name("CON").as_deref(), Some("_CON"));
        assert_eq!(local_file_name("nul.txt").as_deref(), Some("_nul.txt"));
        assert_eq!(local_file_name(".hidden").as_deref(), Some(".hidden"));
        assert_eq!(local_file_name(&"x".repeat(500)).unwrap().len(), 200);
        for evil in ["../x", "a/../../b", "..\\x", "/", "\\"] {
            let n = local_file_name(evil).unwrap_or_default();
            assert!(
                !n.contains('/') && !n.contains('\\') && n != "..",
                "{evil} -> {n}"
            );
        }
    }
}
