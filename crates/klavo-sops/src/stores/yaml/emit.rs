//! Writing YAML the way sops (go-yaml v3, 4-space indentation) writes it.

use crate::cipher::is_enc;
use crate::tree::{Comment, Entry, Node, Scalar};
use regex::Regex;
use std::sync::LazyLock;

/// Writes a document (and, if given, its `sops` metadata as the last key).
///
/// With metadata the file is encrypted, and comments are placed the way sops
/// places them there: inline comments stay inline, and encrypted comments in a
/// list become list items. Without metadata (decrypted output) every comment is
/// written on its own line, above the entry it belonged to.
pub fn emit(doc: &Node, metadata: Option<&Node>) -> String {
    let sops = metadata.map(|m| Entry::Pair("sops".into(), m.clone()));
    let mut w = Writer {
        out: String::new(),
        encrypted: metadata.is_some(),
    };
    match doc {
        Node::Map(entries) | Node::List(entries) => {
            let all: Vec<&Entry> = entries.iter().chain(sops.as_ref()).collect();
            let is_list = matches!(doc, Node::List(_));
            if has_values(&all) {
                w.entries(&all, is_list, 0, None);
            } else {
                w.comments_only(&all, is_list, 0);
                w.out.push_str(if is_list { "[]\n" } else { "{}\n" });
            }
        }
        Node::Scalar(s) => {
            let (head, body) = scalar(s, 0, false);
            w.out.push_str(&head);
            w.out.push('\n');
            w.out.push_str(&body.unwrap_or_default());
        }
    }
    w.out
}

struct Writer {
    out: String,
    encrypted: bool,
}

impl Writer {
    /// Writes the entries of a map or list whose entries start at column `col`.
    /// `prefix` replaces the indentation of the first entry's line (a map or
    /// list that is itself a list item starts on its parent's `- ` line).
    fn entries(
        &mut self,
        entries: &[&Entry],
        is_list: bool,
        col: usize,
        mut prefix: Option<String>,
    ) {
        let mut i = 0;
        while i < entries.len() {
            let entry = entries[i];
            i += 1;
            if let Entry::Comment(c) = entry {
                self.own_line(c, is_list, col, &mut prefix);
                continue;
            }
            let mut inline = Vec::new();
            while let Some(Entry::Comment(c)) = entries.get(i).copied() {
                if !c.inline {
                    break;
                }
                i += 1;
                if self.stays_inline(c, is_list) {
                    inline.push(c);
                } else {
                    self.own_line(c, is_list, col, &mut prefix);
                }
            }
            let start = prefix.take().unwrap_or_else(|| indent(col));
            match entry {
                Entry::Pair(k, v) => self.pair(start, k, v, col, &inline),
                Entry::Item(v) => self.item(start, v, col, &inline),
                Entry::Comment(_) => unreachable!(),
            }
        }
    }

    fn pair(&mut self, start: String, key: &str, value: &Node, col: usize, inline: &[&Comment]) {
        let line = format!("{start}{}:", scalar_str(key, 0, true).0);
        self.value(line, value, child_of_map(col), inline);
    }

    fn item(&mut self, start: String, value: &Node, col: usize, inline: &[&Comment]) {
        let line = format!("{start}-");
        match value {
            Node::Map(es) | Node::List(es) if has_values(&refs(es)) => {
                for c in inline {
                    self.own_line(c, true, col, &mut None);
                }
                let is_list = matches!(value, Node::List(_));
                self.entries(&refs(es), is_list, col + 2, Some(format!("{line} ")));
            }
            _ => self.value(line, value, col + 2, inline),
        }
    }

    /// Writes ` value` after `line` (a `key:` or `-`); nested maps and lists
    /// go on the following lines at column `child`.
    fn value(&mut self, line: String, value: &Node, child: usize, inline: &[&Comment]) {
        match value {
            Node::Scalar(s) => {
                let (head, body) = scalar(s, child, false);
                self.out.push_str(&line);
                self.out.push(' ');
                self.out.push_str(&head);
                self.inline(inline);
                self.out.push_str(&body.unwrap_or_default());
            }
            Node::Map(es) | Node::List(es) => {
                let es = refs(es);
                let is_list = matches!(value, Node::List(_));
                if has_values(&es) {
                    self.out.push_str(&line);
                    self.inline(inline);
                    self.entries(&es, is_list, child, None);
                } else {
                    self.comments_only(&es, is_list, child);
                    self.out.push_str(&line);
                    self.out.push_str(if is_list { " []" } else { " {}" });
                    self.inline(inline);
                }
            }
        }
    }

    /// Ends the current line, with its inline comments.
    fn inline(&mut self, comments: &[&Comment]) {
        for c in comments {
            self.out.push_str(" #");
            self.out.push_str(&c.text);
        }
        self.out.push('\n');
    }

    /// The comments of a map or list that has no values (written as `{}` or `[]`).
    fn comments_only(&mut self, entries: &[&Entry], is_list: bool, col: usize) {
        for e in entries {
            if let Entry::Comment(c) = e {
                self.own_line(c, is_list, col, &mut None);
            }
        }
    }

    fn stays_inline(&self, c: &Comment, is_list: bool) -> bool {
        self.encrypted && !(is_list && is_enc(&c.text))
    }

    /// A comment on its own line; in an encrypted file's list, sops writes an
    /// encrypted comment as a list item, which then takes a pending `prefix`
    /// (the parent's `- `) like any other item.
    fn own_line(&mut self, c: &Comment, is_list: bool, col: usize, prefix: &mut Option<String>) {
        if self.encrypted && is_list && is_enc(&c.text) {
            let start = prefix.take().unwrap_or_else(|| indent(col));
            self.out.push_str(&start);
            self.out.push_str("- ");
            self.out.push_str(&scalar_str(&c.text, col + 2, false).0);
        } else {
            self.out.push_str(&indent(col));
            self.out.push('#');
            self.out.push_str(&c.text);
        }
        self.out.push('\n');
    }
}

fn refs(entries: &[Entry]) -> Vec<&Entry> {
    entries.iter().collect()
}

fn has_values(entries: &[&Entry]) -> bool {
    entries.iter().any(|e| !matches!(e, Entry::Comment(_)))
}

fn indent(col: usize) -> String {
    " ".repeat(col)
}

/// The column of a map value's nested entries: go-yaml aligns them to the next
/// multiple of the indentation (4).
fn child_of_map(col: usize) -> usize {
    4 * ((col + 4) / 4)
}

/// A scalar's text on its line, and for a literal block, the following lines
/// (indented to `block_indent`).
fn scalar(s: &Scalar, block_indent: usize, key: bool) -> (String, Option<String>) {
    match s {
        Scalar::Str(v) => scalar_str(v, block_indent, key),
        Scalar::Int(i) => (i.to_string(), None),
        Scalar::Float(f) => (go_float(*f), None),
        Scalar::Bool(b) => (b.to_string(), None),
        Scalar::Null => ("null".into(), None),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Style {
    Plain,
    Single,
    Double,
    Literal,
}

fn scalar_str(v: &str, block_indent: usize, key: bool) -> (String, Option<String>) {
    match style(v, key) {
        Style::Plain => (v.to_string(), None),
        Style::Single => (format!("'{}'", v.replace('\'', "''")), None),
        Style::Double => (double_quoted(v), None),
        Style::Literal => literal(v, block_indent),
    }
}

/// go-yaml's choice: a multi-line string asks for a literal block, a string
/// that would read back as another type asks for double quotes, anything else
/// for plain; the emitter then falls back when the request can't hold the text.
fn style(v: &str, key: bool) -> Style {
    if v.contains(['\u{2028}', '\u{2029}']) {
        return Style::Double;
    }
    let mut style = if v.contains('\n') {
        Style::Literal
    } else if plain_reads_as_str(v) && !is_base60_float(v) && !is_old_bool(v) {
        Style::Plain
    } else {
        Style::Double
    };
    let a = analyze(v);
    if key && a.multiline {
        style = Style::Double;
    }
    if style == Style::Plain && !a.plain_allowed {
        style = Style::Single;
    }
    if style == Style::Single && !a.single_allowed {
        style = Style::Double;
    }
    if style == Style::Literal && (!a.block_allowed || key) {
        style = Style::Double;
    }
    style
}

struct Analysis {
    multiline: bool,
    plain_allowed: bool,
    single_allowed: bool,
    block_allowed: bool,
}

/// go-yaml's `yaml_emitter_analyze_scalar`, for block context.
fn analyze(v: &str) -> Analysis {
    if v.is_empty() {
        return Analysis {
            multiline: false,
            plain_allowed: true,
            single_allowed: true,
            block_allowed: false,
        };
    }
    let chars: Vec<char> = v.chars().collect();
    let n = chars.len();
    let mut indicators = v.starts_with("---") || v.starts_with("...");
    let (mut line_breaks, mut special, mut tabs) = (false, false, false);
    let (mut leading_space, mut leading_break) = (false, false);
    let (mut trailing_space, mut trailing_break) = (false, false);
    let (mut break_space, mut space_break) = (false, false);
    let (mut previous_space, mut previous_break) = (false, false);
    let mut preceded_by_whitespace = true;
    for (i, &c) in chars.iter().enumerate() {
        let followed_by_whitespace = i + 1 >= n || is_blank(chars[i + 1]);
        if i == 0 {
            match c {
                '#' | ',' | '[' | ']' | '{' | '}' | '&' | '*' | '!' | '|' | '>' | '\'' | '"'
                | '%' | '@' | '`' => indicators = true,
                '?' | ':' | '-' if followed_by_whitespace => indicators = true,
                _ => {}
            }
        } else {
            match c {
                ':' if followed_by_whitespace => indicators = true,
                '#' if preceded_by_whitespace => indicators = true,
                _ => {}
            }
        }
        if c == '\t' {
            tabs = true;
        } else if !is_printable(c) {
            special = true;
        }
        if c == ' ' {
            leading_space |= i == 0;
            trailing_space |= i + 1 == n;
            break_space |= previous_break;
            (previous_space, previous_break) = (true, false);
        } else if is_break(c) {
            line_breaks = true;
            leading_break |= i == 0;
            trailing_break |= i + 1 == n;
            space_break |= previous_space;
            (previous_space, previous_break) = (false, true);
        } else {
            (previous_space, previous_break) = (false, false);
        }
        preceded_by_whitespace = is_blank(c) || is_break(c) || c == '\0';
    }
    let mut a = Analysis {
        multiline: line_breaks,
        plain_allowed: true,
        single_allowed: true,
        block_allowed: true,
    };
    if leading_space
        || leading_break
        || trailing_space
        || trailing_break
        || line_breaks
        || indicators
    {
        a.plain_allowed = false;
    }
    if trailing_space {
        a.block_allowed = false;
    }
    if break_space || space_break || tabs || special {
        a.plain_allowed = false;
        a.single_allowed = false;
    }
    if space_break || special {
        a.block_allowed = false;
    }
    a
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

fn is_break(c: char) -> bool {
    matches!(c, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

fn is_printable(c: char) -> bool {
    matches!(c, '\n' | ' '..='~' | '\u{A0}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}')
        && c != '\u{FEFF}'
}

fn double_quoted(v: &str) -> String {
    let mut out = String::from("\"");
    for c in v.chars() {
        if is_printable(c) && !is_break(c) && c != '"' && c != '\\' {
            out.push(c);
            continue;
        }
        out.push('\\');
        match c {
            '\0' => out.push('0'),
            '\u{7}' => out.push('a'),
            '\u{8}' => out.push('b'),
            '\t' => out.push('t'),
            '\n' => out.push('n'),
            '\u{b}' => out.push('v'),
            '\u{c}' => out.push('f'),
            '\r' => out.push('r'),
            '\u{1b}' => out.push('e'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '\u{85}' => out.push('N'),
            '\u{2028}' => out.push('L'),
            '\u{2029}' => out.push('P'),
            c if (c as u32) <= 0xFF => out.push_str(&format!("x{:02X}", c as u32)),
            c if (c as u32) <= 0xFFFF => out.push_str(&format!("u{:04X}", c as u32)),
            c => out.push_str(&format!("U{:08X}", c as u32)),
        }
    }
    out.push('"');
    out
}

/// A literal block: `|` with go-yaml's indentation and chomping hints, then the
/// text's lines at `block_indent`.
fn literal(v: &str, block_indent: usize) -> (String, Option<String>) {
    let mut head = String::from("|");
    if v.starts_with(' ') || v.starts_with(is_break) {
        head.push('4');
    }
    let mut rev = v.chars().rev();
    let (last, before) = (rev.next(), rev.next());
    match (last.is_some_and(is_break), before) {
        (false, _) => head.push('-'),
        (true, None) => head.push('+'),
        (true, Some(b)) if is_break(b) => head.push('+'),
        _ => {}
    }
    let pad = indent(block_indent);
    let mut body = String::new();
    let mut line_start = true;
    for c in v.chars() {
        if c == '\n' {
            body.push('\n');
            line_start = true;
        } else {
            if line_start {
                body.push_str(&pad);
                line_start = false;
            }
            body.push(c);
        }
    }
    if !body.ends_with('\n') {
        body.push('\n');
    }
    (head, Some(body))
}

/// A float the way Go's `strconv.FormatFloat(f, 'g', -1, 64)` writes it, with
/// YAML's spellings of infinity and NaN.
fn go_float(f: f64) -> String {
    if f.is_nan() {
        return ".nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { ".inf" } else { "-.inf" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.into();
    }
    let sci = format!("{f:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..21).contains(&exp) && exp < 6 {
        return format!("{f}");
    }
    let sign = if exp < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", exp.abs())
}

/// Whether go-yaml reads `v`, unquoted, as a string.
fn plain_reads_as_str(v: &str) -> bool {
    const OTHER: [&str; 23] = [
        "", "~", "null", "Null", "NULL", "true", "True", "TRUE", "false", "False", "FALSE", ".nan",
        ".NaN", ".NAN", ".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF", "-.inf", "-.Inf",
        "-.INF",
    ];
    if OTHER.contains(&v) {
        return false;
    }
    match v.as_bytes()[0] {
        b'.' => !parses_as_float(v),
        b'0'..=b'9' | b'+' | b'-' => {
            if is_timestamp(v) {
                return false;
            }
            let plain = v.replace('_', "");
            !(parses_as_int(&plain) || (FLOAT.is_match(&plain) && parses_as_float(&plain)))
        }
        _ => true,
    }
}

static FLOAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$").unwrap());

static BASE60: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?$").unwrap());

static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})",
        r"(?:[Tt]([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[.,][0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})",
        r"| ([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[.,][0-9]+)?)?$"
    ))
    .unwrap()
});

fn parses_as_float(v: &str) -> bool {
    v.parse::<f64>().is_ok_and(f64::is_finite)
}

/// Go's `strconv.ParseInt(v, 0, 64)` or `ParseUint`: decimal, `0x`, `0o`, `0b`
/// or a leading-zero octal.
fn parses_as_int(v: &str) -> bool {
    let (negative, body) = match v.as_bytes().first() {
        Some(b'+') => (false, &v[1..]),
        Some(b'-') => (true, &v[1..]),
        _ => (false, v),
    };
    let lower = body.to_ascii_lowercase();
    let (radix, digits) = if let Some(d) = lower.strip_prefix("0x") {
        (16, d)
    } else if let Some(d) = lower.strip_prefix("0o") {
        (8, d)
    } else if let Some(d) = lower.strip_prefix("0b") {
        (2, d)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, &lower[1..])
    } else {
        (10, lower.as_str())
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return false;
    }
    match u64::from_str_radix(digits, radix) {
        Ok(n) => !negative || n <= 1 << 63,
        Err(_) => false,
    }
}

/// go-yaml quotes strings that YAML 1.1 reads as base-60 numbers (`1:20`).
fn is_base60_float(v: &str) -> bool {
    v.contains(':') && BASE60.is_match(v)
}

/// go-yaml quotes YAML 1.1's other booleans.
fn is_old_bool(v: &str) -> bool {
    matches!(
        v,
        "y" | "Y"
            | "yes"
            | "Yes"
            | "YES"
            | "n"
            | "N"
            | "no"
            | "No"
            | "NO"
            | "on"
            | "On"
            | "ON"
            | "off"
            | "Off"
            | "OFF"
    )
}

/// go-yaml's timestamp formats, with Go's range checks.
fn is_timestamp(v: &str) -> bool {
    let Some(c) = TIMESTAMP.captures(v) else {
        return false;
    };
    let num = |i: usize| c.get(i).map(|m| m.as_str().parse::<u32>().unwrap_or(99));
    let (year, month, day) = (
        num(1).unwrap_or(0),
        num(2).unwrap_or(0),
        num(3).unwrap_or(0),
    );
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return false,
    };
    if day == 0 || day > days {
        return false;
    }
    let time = num(4)
        .zip(num(5))
        .zip(num(6))
        .or(num(7).zip(num(8)).zip(num(9)));
    time.is_none_or(|((h, m), s)| h < 24 && m < 60 && s < 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Comment, Entry, Node, Scalar};

    fn s(v: &str) -> Node {
        Node::Scalar(Scalar::Str(v.into()))
    }

    fn one(key: &str, value: Node) -> String {
        emit(&Node::Map(vec![Entry::Pair(key.into(), value)]), None)
    }

    #[test]
    fn strings_quoted_like_go_yaml() {
        assert_eq!(one("k", s("plain")), "k: plain\n");
        assert_eq!(one("k", s("")), "k: \"\"\n");
        for v in [
            "42",
            "true",
            "null",
            "~",
            "y",
            "N",
            "off",
            "0x1F",
            "017",
            "1_000",
            "1.5",
            ".5",
            "1:20",
            "2026-12-08",
            "2026-12-08T16:12:52Z",
        ] {
            assert_eq!(one("k", s(v)), format!("k: \"{v}\"\n"), "{v}");
        }
        for v in [
            "yes-string",
            "1e400",
            "3.13.3",
            "http://example.com/path#frag",
            "a:b",
            "ENC[AES256_GCM,data:x,type:str]",
        ] {
            assert_eq!(one("k", s(v)), format!("k: {v}\n"), "{v}");
        }
        assert_eq!(one("k", s("a # b")), "k: 'a # b'\n");
        assert_eq!(one("k", s("it's: x")), "k: 'it''s: x'\n");
        assert_eq!(one("k", s(" pad ")), "k: ' pad '\n");
        assert_eq!(one("k", s("- x")), "k: '- x'\n");
        assert_eq!(one("k", s("tab\there")), "k: \"tab\\there\"\n");
        assert_eq!(
            one("k", s("ok ž 🐴\u{7f}")),
            "k: \"ok ž \\U0001F434\\x7F\"\n"
        );
        assert_eq!(one("y", s("v")), "\"y\": v\n");
    }

    #[test]
    fn multi_line_strings_are_literal_blocks() {
        assert_eq!(one("k", s("a\nb\n")), "k: |\n    a\n    b\n");
        assert_eq!(one("k", s("a\n\nb")), "k: |-\n    a\n\n    b\n");
        assert_eq!(one("k", s("a\n\n")), "k: |+\n    a\n\n");
        assert_eq!(one("k", s("a \nb")), "k: \"a \\nb\"\n");
        let list = Node::List(vec![Entry::Item(s("a\nb\n"))]);
        assert_eq!(one("k", list), "k:\n    - |\n      a\n      b\n");
    }

    #[test]
    fn numbers_like_go() {
        let f = |v: f64| one("k", Node::Scalar(Scalar::Float(v)));
        assert_eq!(f(0.5), "k: 0.5\n");
        assert_eq!(f(1e10), "k: 1e+10\n");
        assert_eq!(f(123456.0), "k: 123456\n");
        assert_eq!(f(1234567.0), "k: 1.234567e+06\n");
        assert_eq!(f(0.0001), "k: 0.0001\n");
        assert_eq!(f(0.00001), "k: 1e-05\n");
        assert_eq!(f(f64::NEG_INFINITY), "k: -.inf\n");
        assert_eq!(f(f64::NAN), "k: .nan\n");
        assert_eq!(one("k", Node::Scalar(Scalar::Int(-17))), "k: -17\n");
        assert_eq!(one("k", Node::Scalar(Scalar::Null)), "k: null\n");
        assert_eq!(one("k", Node::Scalar(Scalar::Bool(false))), "k: false\n");
    }

    #[test]
    fn nesting_and_empty_containers() {
        let doc = Node::Map(vec![
            Entry::Pair(
                "m".into(),
                Node::Map(vec![Entry::Pair("a".into(), s("1x"))]),
            ),
            Entry::Pair(
                "l".into(),
                Node::List(vec![
                    Entry::Item(Node::Map(vec![
                        Entry::Pair("name".into(), s("x")),
                        Entry::Pair(
                            "deep".into(),
                            Node::Map(vec![Entry::Pair("z".into(), s("v"))]),
                        ),
                    ])),
                    Entry::Item(Node::List(vec![Entry::Item(s("a")), Entry::Item(s("b"))])),
                ]),
            ),
            Entry::Pair("e".into(), Node::List(vec![])),
            Entry::Pair("f".into(), Node::Map(vec![])),
        ]);
        assert_eq!(
            emit(&doc, None),
            "m:\n    a: 1x\nl:\n    - name: x\n      deep:\n        z: v\n    - - a\n      - b\ne: []\nf: {}\n"
        );
        assert_eq!(emit(&Node::Map(vec![]), None), "{}\n");
    }

    #[test]
    fn encrypted_comment_first_in_nested_list_takes_the_dash() {
        let enc = "ENC[AES256_GCM,data:a,iv:b,tag:c,type:comment]";
        let inner = Node::List(vec![
            Entry::Comment(Comment {
                text: enc.into(),
                inline: false,
            }),
            Entry::Item(s("x")),
        ]);
        let doc = Node::Map(vec![Entry::Pair(
            "l".into(),
            Node::List(vec![Entry::Item(inner)]),
        )]);
        let meta = Node::Map(vec![Entry::Pair("version".into(), s("3.13.3"))]);
        assert_eq!(
            emit(&doc, Some(&meta)),
            format!("l:\n    - - {enc}\n      - x\nsops:\n    version: 3.13.3\n")
        );
    }

    #[test]
    fn comments_inline_when_encrypted_and_above_when_plain() {
        let c = |t: &str, inline| {
            Entry::Comment(Comment {
                text: t.into(),
                inline,
            })
        };
        let doc = Node::Map(vec![
            c(" head", false),
            Entry::Pair("k".into(), s("v")),
            c(" note", true),
            Entry::Pair(
                "l".into(),
                Node::List(vec![
                    Entry::Item(s("x")),
                    c("ENC[AES256_GCM,data:a,iv:b,tag:c,type:comment]", true),
                ]),
            ),
        ]);
        let meta = Node::Map(vec![Entry::Pair("version".into(), s("3.13.3"))]);
        assert_eq!(
            emit(&doc, Some(&meta)),
            "# head\nk: v # note\nl:\n    - ENC[AES256_GCM,data:a,iv:b,tag:c,type:comment]\n    - x\nsops:\n    version: 3.13.3\n"
        );
        assert_eq!(
            emit(&doc, None),
            "# head\n# note\nk: v\nl:\n    #ENC[AES256_GCM,data:a,iv:b,tag:c,type:comment]\n    - x\n"
        );
    }
}
