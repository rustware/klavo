//! Group paths: a small glob syntax, turned into the `path_regex` sops reads.
//!
//! Segments are separated by `/`. `*` matches within a segment, `?` one
//! character, and `**` (a whole segment) any number of directories.
//! Everything else is literal. Generated regexes accept `/` and `\` as
//! separators, because sops matches Windows paths with `\`.

use crate::Error;

/// The longest glob accepted, in characters. Checking two globs for
/// overlap costs the product of their lengths.
const MAX_GLOB_CHARS: usize = 1024;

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
    if glob.chars().count() > MAX_GLOB_CHARS {
        let start: String = glob.chars().take(40).collect();
        return Err(bad(
            &format!("{start}…"),
            &format!("it's longer than {MAX_GLOB_CHARS} characters; shorten it with `*` or `**`"),
        ));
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

/// What stands for each member's name in a personal group's patterns.
pub const NAME: &str = "{name}";

/// Whether a pattern holds [`NAME`], which makes its group personal.
pub fn is_personal(glob: &str) -> bool {
    glob.contains(NAME)
}

/// One member's glob: [`NAME`] replaced by their name. Names are made of
/// `a-z`, `0-9`, `-` and `_`, which globs read literally.
pub fn for_member(glob: &str, name: &str) -> String {
    glob.replace(NAME, name)
}

/// The glob every member's version of `glob` falls within: [`NAME`] as
/// `*`. Overlaps between groups are checked with it.
pub fn any_member(glob: &str) -> String {
    glob.replace(NAME, "*")
}

/// Checks a group's pattern: a valid glob, where [`NAME`], if there, comes
/// once, starts a part, is followed by `/`, `.` or nothing, and has no
/// wildcard before it. Then no path can match two members' versions: the
/// part that holds a name is that name up to the first `.`, and names
/// have no `.`.
pub fn check_pattern(glob: &str) -> Result<(), Error> {
    let Some(at) = glob.find(NAME) else {
        glob_to_regex(glob)?;
        return Ok(());
    };
    let placeholder = |reason: &str| bad(glob, reason);
    if glob.matches(NAME).count() > 1 {
        return Err(placeholder("`{name}` can appear only once"));
    }
    let (before, after) = (&glob[..at], &glob[at + NAME.len()..]);
    if !(before.is_empty() || before.ends_with('/')) {
        return Err(placeholder(
            "`{name}` must start a part of the path, as in `secrets/{name}/**`",
        ));
    }
    if !(after.is_empty() || after.starts_with('/') || after.starts_with('.')) {
        return Err(placeholder(
            "`{name}` must be followed by `/`, `.` or nothing, as in `secrets/{name}/**` or `certs/{name}.pem`",
        ));
    }
    if before.contains(['*', '?']) {
        return Err(placeholder(
            "no `*`, `?` or `**` can come before `{name}`, so each member's files stay apart",
        ));
    }
    glob_to_regex(&any_member(glob)).map_err(|e| match e {
        Error::BadGlob { reason, .. } => placeholder(&reason),
        other => other,
    })?;
    Ok(())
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

/// What one step of a glob's automaton reads.
#[derive(Clone, Copy)]
enum Step {
    /// This character (never a separator: globs can't hold `\`).
    Char(char),
    /// Any character but a separator.
    NotSep,
    /// A separator: `/` or `\`.
    Sep,
    /// Any character, separators included.
    Any,
}

impl Step {
    /// Whether some character is read by both steps. Separators, each
    /// literal character, and every other character are the only kinds
    /// of input the automata tell apart.
    fn meets(self, other: Step) -> bool {
        match (self, other) {
            (Step::Char(a), Step::Char(b)) => a == b,
            (Step::Sep, Step::Char(_) | Step::NotSep)
            | (Step::Char(_) | Step::NotSep, Step::Sep) => false,
            _ => true,
        }
    }
}

/// A glob as an automaton with empty moves, matching what its regex
/// matches: one state per position in the glob, plus one inside each
/// middle `**`. State 0 starts.
struct Automaton {
    empty: Vec<Vec<usize>>,
    steps: Vec<Vec<(Step, usize)>>,
    accept: usize,
}

impl Automaton {
    fn new(glob: &str) -> Result<Automaton, Error> {
        let segs = segments(glob)?;
        let mut m = Automaton {
            empty: vec![Vec::new()],
            steps: vec![Vec::new()],
            accept: 0,
        };
        let mut at = 0;
        let last = segs.len() - 1;
        for (i, seg) in segs.iter().enumerate() {
            if *seg == "**" {
                if i == last {
                    // `.*`
                    m.steps[at].push((Step::Any, at));
                } else {
                    // `(?:.*SEP)?`: skipped, or anything up to a separator.
                    let inside = m.state();
                    let after = m.state();
                    m.empty[at].push(after);
                    m.empty[at].push(inside);
                    m.steps[inside].push((Step::Any, inside));
                    m.steps[inside].push((Step::Sep, after));
                    at = after;
                }
                continue;
            }
            for c in seg.chars() {
                at = match c {
                    '*' => {
                        m.steps[at].push((Step::NotSep, at));
                        let after = m.state();
                        m.empty[at].push(after);
                        after
                    }
                    '?' => m.step(at, Step::NotSep),
                    c => m.step(at, Step::Char(c)),
                };
            }
            if i != last {
                at = m.step(at, Step::Sep);
            }
        }
        m.accept = at;
        Ok(m)
    }

    fn state(&mut self) -> usize {
        self.empty.push(Vec::new());
        self.steps.push(Vec::new());
        self.steps.len() - 1
    }

    /// A new state, reached from `from` by `step`.
    fn step(&mut self, from: usize, step: Step) -> usize {
        let to = self.state();
        self.steps[from].push((step, to));
        to
    }
}

/// Whether some path matches both globs. Exact: a search over pairs of
/// states of the globs' automata, stepping both on the same character,
/// looks for a pair where both accept. Its cost is bounded by the number
/// of pairs, the product of the globs' lengths.
pub fn globs_overlap(a: &str, b: &str) -> Result<bool, Error> {
    let (ma, mb) = (Automaton::new(a)?, Automaton::new(b)?);
    let width = mb.steps.len();
    let mut seen = vec![false; ma.steps.len() * width];
    let mut stack = vec![(0, 0)];
    seen[0] = true;
    while let Some((sa, sb)) = stack.pop() {
        if sa == ma.accept && sb == mb.accept {
            return Ok(true);
        }
        let mut visit = |ta: usize, tb: usize| {
            let seen = &mut seen[ta * width + tb];
            if !*seen {
                *seen = true;
                stack.push((ta, tb));
            }
        };
        for &ta in &ma.empty[sa] {
            visit(ta, sb);
        }
        for &tb in &mb.empty[sb] {
            visit(sa, tb);
        }
        for &(x, ta) in &ma.steps[sa] {
            for &(y, tb) in &mb.steps[sb] {
                if x.meets(y) {
                    visit(ta, tb);
                }
            }
        }
    }
    Ok(false)
}

/// Whether a `/`-separated, repository-relative path matches.
pub fn path_matches(regex: &regex::Regex, path: &str) -> bool {
    regex.is_match(path)
}
