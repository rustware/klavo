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
        glob: crate::term::clean_line(glob).into_owned(),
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
            "patterns are relative to the directory that holds .sops.yaml; drop the leading `/`",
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

/// Whether some path matches both globs. Exact: both regexes become DFAs,
/// and a search over pairs of their states looks for one that accepts in
/// both at the end of the input.
pub fn globs_overlap(a: &str, b: &str) -> Result<bool, Error> {
    use regex_automata::dfa::{Automaton, StartKind, dense};
    use regex_automata::util::start;
    use regex_automata::{Anchored, util::primitives::StateID};
    use std::collections::{HashSet, VecDeque};

    let build = |glob: &str| -> Result<dense::DFA<Vec<u32>>, Error> {
        dense::Builder::new()
            .configure(dense::Config::new().start_kind(StartKind::Anchored))
            .build(&glob_to_regex(glob)?)
            .map_err(|e| bad(glob, &e.to_string()))
    };
    let (da, db) = (build(a)?, build(b)?);
    let config = start::Config::new().anchored(Anchored::Yes);
    let first = |d: &dense::DFA<Vec<u32>>, glob: &str| {
        d.start_state(&config)
            .map_err(|e| bad(glob, &e.to_string()))
    };
    let start = (first(&da, a)?, first(&db, b)?);
    let mut seen: HashSet<(StateID, StateID)> = HashSet::from([start]);
    let mut queue = VecDeque::from([start]);
    while let Some((sa, sb)) = queue.pop_front() {
        // DFA matches are reported one step late: at the end of the input,
        // the state after the end-of-input transition says.
        if da.is_match_state(da.next_eoi_state(sa)) && db.is_match_state(db.next_eoi_state(sb)) {
            return Ok(true);
        }
        for byte in 0..=255u8 {
            let next = (da.next_state(sa, byte), db.next_state(sb, byte));
            let dead = da.is_dead_state(next.0)
                || db.is_dead_state(next.1)
                || da.is_quit_state(next.0)
                || db.is_quit_state(next.1);
            if !dead && seen.insert(next) {
                queue.push_back(next);
            }
        }
    }
    Ok(false)
}

/// Whether a `/`-separated, repository-relative path matches.
pub fn path_matches(regex: &regex::Regex, path: &str) -> bool {
    regex.is_match(path)
}
