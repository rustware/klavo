//! Group paths: a small glob syntax, turned into the `path_regex` sops reads.
//!
//! Segments are separated by `/`. `*` matches within a segment, `?` one
//! character, and `**` (a whole segment) any number of directories.
//! Everything else is literal. Generated regexes accept `/` and `\` as
//! separators, because sops matches Windows paths with `\`.

use crate::Error;

const SEP: &str = r"[/\\]";
const NOT_SEP: &str = r"[^/\\]";

fn bad(glob: &str, reason: &str) -> Error {
    Error::BadGlob {
        glob: glob.to_string(),
        reason: reason.to_string(),
    }
}

/// The segments of a valid glob.
fn segments(glob: &str) -> Result<Vec<&str>, Error> {
    if glob.is_empty() {
        return Err(bad(glob, "it's empty"));
    }
    if glob.starts_with('/') {
        return Err(bad(
            glob,
            "paths are relative to the repository; drop the leading `/`",
        ));
    }
    if let Some(c) = glob
        .chars()
        .find(|c| "[]{}\\".contains(*c) || c.is_control())
    {
        return Err(bad(
            glob,
            &format!(
                "`{}` isn't supported; use `*`, `?` and `**`",
                c.escape_default()
            ),
        ));
    }
    let segs: Vec<&str> = glob.split('/').collect();
    for s in &segs {
        match *s {
            "" => return Err(bad(glob, "it has an empty part (`//` or a trailing `/`)")),
            "." | ".." => return Err(bad(glob, "`.` and `..` aren't allowed")),
            _ if s.contains("**") && *s != "**" => {
                return Err(bad(glob, "`**` must be a whole part, as in `a/**/b`"));
            }
            _ => {}
        }
    }
    Ok(segs)
}

/// Escapes regex syntax, leaving common path characters (`-`, `_`) readable.
fn escape(literal: &str, out: &mut String) {
    for c in literal.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
}

/// The anchored `path_regex` for a glob.
pub fn glob_to_regex(glob: &str) -> Result<String, Error> {
    let segs = segments(glob)?;
    let mut out = String::from("^");
    let last = segs.len() - 1;
    for (i, seg) in segs.iter().enumerate() {
        if *seg == "**" {
            if i == last {
                out.push_str(".*");
            } else {
                out.push_str(&format!("(?:.*{SEP})?"));
            }
            continue;
        }
        let mut literal = String::new();
        for c in seg.chars() {
            match c {
                '*' | '?' => {
                    escape(&literal, &mut out);
                    literal.clear();
                    out.push_str(NOT_SEP);
                    if c == '*' {
                        out.push('*');
                    }
                }
                _ => literal.push(c),
            }
        }
        escape(&literal, &mut out);
        if i != last {
            out.push_str(SEP);
        }
    }
    out.push('$');
    Ok(out)
}

/// A path the glob matches, used to spot groups that overlap before any
/// file exists: wildcards become `w`, and `**/` disappears.
pub fn sample_path(glob: &str) -> String {
    let segs: Vec<&str> = glob.split('/').collect();
    let last = segs.len() - 1;
    let mut parts = Vec::new();
    for (i, seg) in segs.iter().enumerate() {
        if *seg == "**" {
            if i == last {
                parts.push("w".to_string());
            }
            continue;
        }
        parts.push(seg.replace(['*', '?'], "w"));
    }
    parts.join("/")
}

/// Whether a `/`-separated, repository-relative path matches.
pub fn path_matches(regex: &regex::Regex, path: &str) -> bool {
    regex.is_match(path)
}
