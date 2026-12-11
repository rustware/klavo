//! YAML, read with comments kept in place and written the way sops writes it.

mod comments;
mod emit;
mod parse;
mod resolve;

pub(crate) use emit::{double_quoted, emit};
pub(crate) use parse::MAX_DEPTH;
pub(crate) use parse::parse;

/// The first character that sops reads as a YAML line break and Klavo's
/// reader doesn't (U+0085, U+2028, U+2029), with its 1-based line.
pub(crate) fn sops_line_break(text: &str) -> Option<(usize, char)> {
    let mut line = 1;
    for c in text.chars() {
        match c {
            '\u{85}' | '\u{2028}' | '\u{2029}' => return Some((line, c)),
            '\n' => line += 1,
            _ => {}
        }
    }
    None
}
