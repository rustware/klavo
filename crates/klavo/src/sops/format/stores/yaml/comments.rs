//! Finding comments in YAML source, outside every scalar.

/// A comment found in the source.
#[derive(Debug, Clone)]
pub(super) struct Found {
    /// Character index of the `#`.
    pub index: usize,
    /// 1-based line.
    pub line: usize,
    /// 0-based column, in characters.
    pub col: usize,
    /// The text after `#`.
    pub text: String,
    /// Whether something precedes it on its line.
    pub inline: bool,
}

/// Every comment in `src`. `masked` holds character ranges `[start, end)` that
/// belong to scalars (or aliases), where `#` is content, not a comment. A `#`
/// starts a comment only at the start of a line or after whitespace.
pub(super) fn find(src: &str, masked: &[(usize, usize)]) -> Vec<Found> {
    let chars: Vec<char> = src.chars().collect();
    let mut mask = vec![false; chars.len()];
    for &(start, end) in masked {
        for m in mask.iter_mut().take(end.min(chars.len())).skip(start) {
            *m = true;
        }
    }
    let mut out = Vec::new();
    let (mut line, mut line_start) = (1, 0);
    let mut i = 0;
    while i <= chars.len() {
        // Lines end at `\n`, `\r\n` or a lone `\r`, as in YAML.
        let lone_cr = i < chars.len() && chars[i] == '\r' && chars.get(i + 1) != Some(&'\n');
        if i == chars.len() || chars[i] == '\n' || lone_cr {
            if let Some(found) = in_line(&chars, &mask, line_start, i, line) {
                out.push(found);
            }
            line += 1;
            line_start = i + 1;
        }
        i += 1;
    }
    out
}

fn in_line(chars: &[char], mask: &[bool], start: usize, end: usize, line: usize) -> Option<Found> {
    for i in start..end {
        if chars[i] != '#' || mask[i] {
            continue;
        }
        if i > start && !chars[i - 1].is_whitespace() {
            continue;
        }
        let text: String = chars[i + 1..end].iter().collect();
        let inline = chars[start..i].iter().any(|c| !c.is_whitespace());
        return Some(Found {
            index: i,
            line,
            col: i - start,
            text: text.trim_end_matches('\r').to_string(),
            inline,
        });
    }
    None
}
