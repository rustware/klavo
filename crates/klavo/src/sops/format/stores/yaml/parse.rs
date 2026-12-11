//! Building the tree from YAML events, with comments put where sops puts them.

use super::comments::{self, Found};
use super::resolve::Plain;
use crate::sops::format::Error;
use crate::sops::format::stores::is_enc;
use crate::sops::format::tree::{Comment, Entry, Node, Scalar};
use saphyr_parser::{Event, Parser, ScalarStyle, Span, SpannedEventReceiver};
use std::collections::{HashMap, HashSet, VecDeque};

/// How many values YAML aliases may expand to in one file. go-yaml refuses
/// "excessive aliasing" too: a few nested aliases can otherwise expand to
/// billions of values.
const MAX_ALIAS_EXPANSION: usize = 100_000;

/// How many containers may be nested in one another. Deeper files are
/// refused instead of overflowing the stack of whatever walks the tree.
pub(crate) const MAX_DEPTH: usize = 256;

/// Parses a YAML document; returns it without its `sops` key, and that key's value.
pub(crate) fn parse(src: &str) -> Result<(Node, Option<Node>), Error> {
    let mut collector = Collector::default();
    // Not `Parser::load`, which recurses once per nesting level and would
    // overflow the stack on a hostile file before any limit could apply.
    let mut parser = Parser::new_from_str(src);
    let mut open = 0;
    while let Some(event) = parser.next_event() {
        let (ev, span) = event.map_err(|e| {
            // The scanner stops flow nesting at 255 levels on its own.
            if e.info() == "recursion limit exceeded" {
                return too_deep(e.marker().line());
            }
            Error::Parse {
                line: e.marker().line(),
                message: e.info().to_string(),
            }
        })?;
        match ev {
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                open += 1;
                if open > MAX_DEPTH + 1 {
                    return Err(too_deep(span.start.line()));
                }
            }
            Event::SequenceEnd | Event::MappingEnd => open -= 1,
            _ => {}
        }
        collector.on_event(ev, span);
    }
    let chars: Vec<char> = src.chars().collect();
    let masked: Vec<(usize, usize)> = collector
        .events
        .iter()
        .filter_map(|(ev, span)| {
            let (start, end) = (span.start.index(), span.end.index());
            match ev {
                Ev::Scalar {
                    style: ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted,
                    ..
                } => Some((start, quoted_end(&chars, start).unwrap_or(end))),
                Ev::Scalar { .. } | Ev::Alias(_) => Some((start, end)),
                _ => None,
            }
        })
        .collect();
    let mut builder = Builder {
        events: collector.events,
        pos: 0,
        comments: comments::find(src, &masked).into(),
        anchors: HashMap::new(),
        expanded: 0,
    };
    let mut root = builder.document()?;
    let Node::Map(entries) = &mut root else {
        return Err(Error::Unsupported(
            "the top level of a YAML file must be a map".into(),
        ));
    };
    while let Some(c) = builder.comments.pop_front() {
        entries.push(comment(c));
    }
    let metadata = entries
        .iter()
        .position(|e| matches!(e, Entry::Pair(k, _) if k == "sops"))
        .map(|i| match entries.remove(i) {
            Entry::Pair(_, v) => v,
            _ => unreachable!(),
        });
    Ok((root, metadata))
}

#[derive(Debug, Clone)]
enum Ev {
    DocStart,
    Scalar {
        value: String,
        style: ScalarStyle,
        anchor: usize,
        tag: Option<String>,
    },
    SeqStart {
        anchor: usize,
    },
    SeqEnd,
    MapStart {
        anchor: usize,
    },
    MapEnd,
    Alias(usize),
    Other,
}

#[derive(Default)]
struct Collector {
    events: Vec<(Ev, Span)>,
}

impl<'i> SpannedEventReceiver<'i> for Collector {
    fn on_event(&mut self, ev: Event<'i>, span: Span) {
        let ev = match ev {
            Event::DocumentStart(_) => Ev::DocStart,
            Event::Scalar(v, style, anchor, tag) => Ev::Scalar {
                value: v.into_owned(),
                style,
                anchor,
                tag: tag.map(|t| t.suffix.clone()),
            },
            Event::SequenceStart(anchor, _) => Ev::SeqStart { anchor },
            Event::SequenceEnd => Ev::SeqEnd,
            Event::MappingStart(anchor, _) => Ev::MapStart { anchor },
            Event::MappingEnd => Ev::MapEnd,
            Event::Alias(id) => Ev::Alias(id),
            _ => Ev::Other,
        };
        self.events.push((ev, span));
    }
}

struct Builder {
    events: Vec<(Ev, Span)>,
    pos: usize,
    comments: VecDeque<Found>,
    /// Each anchored node with its height: how many containers are nested in
    /// it along its deepest path (a scalar has 0).
    anchors: HashMap<usize, (Node, usize)>,
    /// Values copied so far by aliases.
    expanded: usize,
}

impl Builder {
    fn next(&mut self) -> Option<(Ev, Span)> {
        let e = self.events.get(self.pos).cloned();
        self.pos += 1;
        e
    }

    fn document(&mut self) -> Result<Node, Error> {
        let mut root = None;
        while let Some((ev, span)) = self.next() {
            match ev {
                Ev::DocStart if root.is_some() => {
                    return Err(Error::Unsupported(
                        "files with several YAML documents".into(),
                    ));
                }
                Ev::Scalar { .. } | Ev::SeqStart { .. } | Ev::MapStart { .. } | Ev::Alias(_) => {
                    if root.is_some() {
                        return Err(Error::Unsupported(
                            "files with several YAML documents".into(),
                        ));
                    }
                    root = Some(self.node(ev, span, 0)?);
                }
                _ => {}
            }
        }
        Ok(match root {
            Some(Node::Scalar(Scalar::Null)) | None => Node::Map(Vec::new()),
            Some(n) => n,
        })
    }

    fn node(&mut self, ev: Ev, span: Span, depth: usize) -> Result<Node, Error> {
        let line = span.start.line();
        let (node, anchor) = match ev {
            Ev::Scalar {
                value,
                style,
                anchor,
                tag,
            } => (
                Node::Scalar(resolve(&value, style, tag.as_deref(), line)?),
                anchor,
            ),
            Ev::Alias(id) => {
                let (n, height) = self.anchors.get(&id).ok_or_else(|| Error::Parse {
                    line,
                    message: "alias to an unknown anchor".into(),
                })?;
                if *height > 0 && depth + height > MAX_DEPTH + 1 {
                    return Err(too_deep(line));
                }
                self.expanded += size(n);
                if self.expanded > MAX_ALIAS_EXPANSION {
                    return Err(Error::Unsupported(format!(
                        "line {line}: YAML aliases that expand to more than {MAX_ALIAS_EXPANSION} values"
                    )));
                }
                (n.clone(), 0)
            }
            Ev::MapStart { anchor } => (self.container(true, depth)?, anchor),
            Ev::SeqStart { anchor } => (self.container(false, depth)?, anchor),
            _ => {
                return Err(Error::Parse {
                    line: span.start.line(),
                    message: "unexpected YAML event".into(),
                });
            }
        };
        if anchor != 0 {
            let height = height(&node);
            self.anchors.insert(anchor, (node.clone(), height));
        }
        Ok(node)
    }

    fn container(&mut self, is_map: bool, depth: usize) -> Result<Node, Error> {
        let (start_line, start_col) = {
            let start = self.events[self.pos - 1].1.start;
            (start.line(), start.col())
        };
        if depth > MAX_DEPTH {
            return Err(too_deep(start_line));
        }
        let mut entries = Vec::new();
        let mut keys = HashSet::new();
        let mut entry_col: Option<usize> = None;
        loop {
            let Some((ev, span)) = self.next() else {
                return Err(Error::Parse {
                    line: 0,
                    message: "unexpected end of YAML".into(),
                });
            };
            if matches!(ev, Ev::MapEnd | Ev::SeqEnd) {
                let col = entry_col.unwrap_or(start_col);
                while let Some(c) = self.comments.front() {
                    if c.index < span.start.index() && !c.inline && c.col >= col {
                        let c = self.comments.pop_front().unwrap();
                        // Like go-yaml and sops: a comment after a nested
                        // map's last key, at that key's column, belongs at
                        // the end of that key's value (outside the root).
                        match entries.last_mut() {
                            Some(Entry::Pair(_, Node::Map(child) | Node::List(child)))
                                if depth > 0 && is_map && !child.is_empty() =>
                            {
                                child.push(comment(c))
                            }
                            _ => entries.push(comment(c)),
                        }
                    } else {
                        break;
                    }
                }
                break;
            }
            let start = span.start;
            entry_col.get_or_insert(if is_map { start.col() } else { start_col });
            while let Some(c) = self.comments.front() {
                if c.index < start.index() {
                    let c = self.comments.pop_front().unwrap();
                    entries.push(comment(c));
                } else {
                    break;
                }
            }
            if is_map {
                let Ev::Scalar { value: key, .. } = ev else {
                    return Err(Error::Unsupported(format!(
                        "a non-scalar map key (line {})",
                        start.line()
                    )));
                };
                let (vev, vspan) = self.next().ok_or_else(|| Error::Parse {
                    line: start.line(),
                    message: "a key without a value".into(),
                })?;
                if !keys.insert(key.clone()) {
                    return Err(Error::Parse {
                        line: start.line(),
                        message: format!("the key `{key}` appears twice in the same map"),
                    });
                }
                let value = self.node(vev, vspan, depth + 1)?;
                entries.push(Entry::Pair(key, value));
            } else {
                match self.node(ev, span, depth + 1)? {
                    Node::Scalar(Scalar::Str(s)) if is_enc(&s) && s.ends_with(",type:comment]") => {
                        entries.push(Entry::Comment(Comment {
                            text: s,
                            inline: false,
                        }));
                    }
                    value => entries.push(Entry::Item(value)),
                }
            }
            if let Some(c) = self.comments.front()
                && c.inline
                && c.line == start.line()
                && c.index > start.index()
            {
                let c = self.comments.pop_front().unwrap();
                match entries.last_mut() {
                    // sops keeps `key: [] # note` as a comment inside the list.
                    Some(Entry::Pair(_, Node::List(items))) if items.is_empty() => {
                        items.push(comment(c))
                    }
                    _ => entries.push(Entry::Comment(Comment {
                        text: c.text,
                        inline: true,
                    })),
                }
            }
        }
        Ok(if is_map {
            Node::Map(entries)
        } else {
            Node::List(entries)
        })
    }
}

fn too_deep(line: usize) -> Error {
    Error::Unsupported(format!(
        "line {line}: YAML nested more than {MAX_DEPTH} levels deep"
    ))
}

/// How many containers are nested in a node along its deepest path.
fn height(node: &Node) -> usize {
    match node {
        Node::Scalar(_) => 0,
        Node::Map(es) | Node::List(es) => {
            1 + es
                .iter()
                .map(|e| match e {
                    Entry::Pair(_, v) | Entry::Item(v) => height(v),
                    Entry::Comment(_) => 0,
                })
                .max()
                .unwrap_or(0)
        }
    }
}

/// An own-line comment (one taken as a head or trailing comment is never inline).
fn comment(c: Found) -> Entry {
    Entry::Comment(Comment {
        text: c.text,
        inline: false,
    })
}

/// Resolves a scalar the way go-yaml v3 does for sops.
fn resolve(
    value: &str,
    style: ScalarStyle,
    tag: Option<&str>,
    line: usize,
) -> Result<Scalar, Error> {
    if style != ScalarStyle::Plain || tag == Some("str") {
        return Ok(Scalar::Str(value.to_string()));
    }
    Ok(match super::resolve::resolve(value) {
        Plain::Null => Scalar::Null,
        Plain::Bool(b) => Scalar::Bool(b),
        Plain::Int(i) => Scalar::Int(i),
        Plain::Float(f) => Scalar::Float(f),
        Plain::Time(t) => Scalar::Time(t),
        Plain::Str => Scalar::Str(value.to_string()),
        Plain::TooBig => {
            return Err(Error::Unsupported(format!(
                "line {line}: an integer larger than 9223372036854775807, which sops can't store (quote it to keep it as text)"
            )));
        }
    })
}

/// Where a quoted scalar starting at `start` (its opening quote) really ends:
/// saphyr's span runs on to the end of the line, over a following comment.
fn quoted_end(chars: &[char], start: usize) -> Option<usize> {
    let quote = *chars.get(start)?;
    let mut i = start + 1;
    while i < chars.len() {
        match chars[i] {
            '\\' if quote == '"' => i += 2,
            '\'' if quote == '\'' && chars.get(i + 1) == Some(&'\'') => i += 2,
            c if c == quote => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// The number of values in a node (for the alias limit).
fn size(node: &Node) -> usize {
    match node {
        Node::Scalar(_) => 1,
        Node::Map(es) | Node::List(es) => {
            1 + es
                .iter()
                .map(|e| match e {
                    Entry::Pair(_, v) | Entry::Item(v) => size(v),
                    Entry::Comment(_) => 0,
                })
                .sum::<usize>()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sops::format::tree::{Comment, Entry, Node, Scalar};

    fn s(v: &str) -> Node {
        Node::Scalar(Scalar::Str(v.into()))
    }
    fn c(t: &str, inline: bool) -> Entry {
        Entry::Comment(Comment {
            text: t.into(),
            inline,
        })
    }
    fn doc(src: &str) -> Node {
        parse(src).unwrap().0
    }

    #[test]
    fn scalars_resolve_like_go_yaml() {
        let n = doc(
            "a: 1\nb: 0x1F\nc: 0o17\nd: 0.5\ne: true\nf: ~\ng: \"1\"\nh: 1e400\ni: .inf\nj: 18446744073709551616\nk: yes\n",
        );
        let Node::Map(es) = n else { panic!() };
        let vals: Vec<Scalar> = es
            .into_iter()
            .map(|e| match e {
                Entry::Pair(_, Node::Scalar(s)) => s,
                _ => panic!(),
            })
            .collect();
        assert_eq!(vals[0], Scalar::Int(1));
        assert_eq!(vals[1], Scalar::Int(31));
        assert_eq!(vals[2], Scalar::Int(15));
        assert_eq!(vals[3], Scalar::Float(0.5));
        assert_eq!(vals[4], Scalar::Bool(true));
        assert_eq!(vals[5], Scalar::Null);
        assert_eq!(vals[6], Scalar::Str("1".into()));
        assert_eq!(vals[7], Scalar::Str("1e400".into()));
        assert_eq!(vals[8], Scalar::Float(f64::INFINITY));
        assert_eq!(vals[9], Scalar::Float(18446744073709551616.0));
        assert_eq!(vals[10], Scalar::Str("yes".into()));
    }

    #[test]
    fn hash_in_quotes_is_not_comment() {
        assert_eq!(
            doc("a: \"x # y\"\n"),
            Node::Map(vec![Entry::Pair("a".into(), s("x # y"))])
        );
        assert_eq!(
            doc("a: 'x # y'\n"),
            Node::Map(vec![Entry::Pair("a".into(), s("x # y"))])
        );
    }

    #[test]
    fn hash_in_block_scalar_is_not_comment() {
        assert_eq!(
            doc("a: |\n    one\n    # not a comment\nb: 2\n"),
            Node::Map(vec![
                Entry::Pair("a".into(), s("one\n# not a comment\n")),
                Entry::Pair("b".into(), Node::Scalar(Scalar::Int(2))),
            ])
        );
    }

    #[test]
    fn url_fragment() {
        assert_eq!(
            doc("u: http://x/#frag\n"),
            Node::Map(vec![Entry::Pair("u".into(), s("http://x/#frag"))])
        );
    }

    #[test]
    fn inline_comment_follows_its_entry() {
        assert_eq!(
            doc("a: 1 # one\nb: 2\n"),
            Node::Map(vec![
                Entry::Pair("a".into(), Node::Scalar(Scalar::Int(1))),
                c(" one", true),
                Entry::Pair("b".into(), Node::Scalar(Scalar::Int(2))),
            ])
        );
    }

    #[test]
    fn comment_after_last_nested_entry() {
        assert_eq!(
            doc("a:\n    b: 1\n    # c\nd: 2\n"),
            Node::Map(vec![
                Entry::Pair(
                    "a".into(),
                    Node::Map(vec![
                        Entry::Pair("b".into(), Node::Scalar(Scalar::Int(1))),
                        c(" c", false)
                    ])
                ),
                Entry::Pair("d".into(), Node::Scalar(Scalar::Int(2))),
            ])
        );
    }

    #[test]
    fn dedented_comment() {
        assert_eq!(
            doc("a:\n    b: 1\n# c\nd: 2\n"),
            Node::Map(vec![
                Entry::Pair(
                    "a".into(),
                    Node::Map(vec![Entry::Pair("b".into(), Node::Scalar(Scalar::Int(1)))])
                ),
                c(" c", false),
                Entry::Pair("d".into(), Node::Scalar(Scalar::Int(2))),
            ])
        );
    }

    #[test]
    fn head_comment_of_nested_entry() {
        assert_eq!(
            doc("a:\n    # c\n    b: 1\n"),
            Node::Map(vec![Entry::Pair(
                "a".into(),
                Node::Map(vec![
                    c(" c", false),
                    Entry::Pair("b".into(), Node::Scalar(Scalar::Int(1)))
                ])
            )])
        );
    }

    #[test]
    fn comment_ends_at_a_lone_carriage_return() {
        let expected = Node::Map(vec![
            c(" c", false),
            Entry::Pair("a".into(), Node::Scalar(Scalar::Int(1))),
            Entry::Pair("b".into(), Node::Scalar(Scalar::Int(2))),
        ]);
        assert_eq!(doc("# c\ra: 1\rb: 2\r"), expected);
        assert_eq!(doc("# c\r\na: 1\r\nb: 2\r\n"), expected);
    }

    #[test]
    fn comment_at_end_of_document() {
        assert_eq!(
            doc("a: 1\n# end\n"),
            Node::Map(vec![
                Entry::Pair("a".into(), Node::Scalar(Scalar::Int(1))),
                c(" end", false)
            ])
        );
    }

    #[test]
    fn sops_comment_list_items_become_comments() {
        let enc = "ENC[AES256_GCM,data:AA==,iv:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=,tag:AAAAAAAAAAAAAAAAAAAAAA==,type:comment]";
        assert_eq!(
            doc(&format!("l:\n    - {enc}\n    - x\n")),
            Node::Map(vec![Entry::Pair(
                "l".into(),
                Node::List(vec![c(enc, false), Entry::Item(s("x"))])
            )])
        );
    }

    #[test]
    fn anchors_resolve_to_copies() {
        assert_eq!(
            doc("a: &x hi\nb: *x\n"),
            Node::Map(vec![
                Entry::Pair("a".into(), s("hi")),
                Entry::Pair("b".into(), s("hi"))
            ])
        );
    }

    #[test]
    fn metadata_is_split_off() {
        let (d, meta) = parse("a: 1\nsops:\n    version: 3.13.3\n").unwrap();
        assert_eq!(
            d,
            Node::Map(vec![Entry::Pair("a".into(), Node::Scalar(Scalar::Int(1)))])
        );
        assert!(meta.is_some());
    }

    #[test]
    fn multi_document_unsupported() {
        assert!(matches!(
            parse("a: 1\n---\nb: 2\n"),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn invalid_yaml_reports_line() {
        assert!(matches!(parse("a: 1\nb: [\n"), Err(Error::Parse { .. })));
    }

    #[test]
    fn edge_numbers_resolve_like_go_yaml() {
        let doc = "a: 017\nb: 1_000\nc: 1_000.5\nd: -0x1F\ne: +0x1F\nf: 0X1F\ng: .5\nh: 08\n";
        let (Node::Map(es), _) = parse(doc).unwrap() else {
            panic!()
        };
        let values: Vec<Scalar> = es
            .into_iter()
            .map(|e| match e {
                Entry::Pair(_, Node::Scalar(s)) => s,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            values,
            vec![
                Scalar::Int(15),
                Scalar::Int(1000),
                Scalar::Float(1000.5),
                Scalar::Int(-31),
                Scalar::Int(31),
                Scalar::Int(31),
                Scalar::Float(0.5),
                Scalar::Float(8.0),
            ]
        );
    }

    #[test]
    fn integers_sops_cannot_store_are_refused() {
        for v in ["18446744073709551615", "0xFFFFFFFFFFFFFFFF"] {
            let err = parse(&format!("a: {v}\n")).unwrap_err();
            assert!(matches!(err, Error::Unsupported(_)), "{v}: {err}");
            assert!(!err.to_string().contains(v));
        }
    }

    #[test]
    fn dates_resolve_to_time_like_go() {
        let doc = "a: 2001-12-14\nb: 2001-12-14T21:59:43.10-05:00\nc: 2026-12-08t10:00:00+00:00\nd: 2001-12-14 21:59:43.10\ne: \"2001-12-14\"\nf: 2001-13-14\n";
        let (Node::Map(es), _) = parse(doc).unwrap() else {
            panic!()
        };
        let values: Vec<Node> = es
            .into_iter()
            .map(|e| match e {
                Entry::Pair(_, v) => v,
                other => panic!("{other:?}"),
            })
            .collect();
        let t = |s: &str| Node::Scalar(Scalar::Time(s.into()));
        let s = |s: &str| Node::Scalar(Scalar::Str(s.into()));
        assert_eq!(
            values,
            vec![
                t("2001-12-14T00:00:00Z"),
                t("2001-12-14T21:59:43.1-05:00"),
                t("2026-12-08T10:00:00Z"),
                t("2001-12-14T21:59:43.1Z"),
                s("2001-12-14"),
                s("2001-13-14"),
            ]
        );
    }

    #[test]
    fn duplicate_keys_are_refused() {
        let err = parse("a: 1\nb:\n    c: 1\n    c: 2\n").unwrap_err();
        assert!(matches!(err, Error::Parse { line: 4, .. }), "{err}");
    }

    #[test]
    fn alias_bombs_are_refused() {
        let mut doc = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..9 {
            let refs = vec![format!("*a{}", i - 1); 10].join(", ");
            doc.push_str(&format!("a{i}: &a{i} [{refs}]\n"));
        }
        let err = parse(&doc).unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
    }

    #[test]
    fn trailing_comment_at_a_keys_column_goes_into_its_map() {
        let (Node::Map(root), _) =
            parse("top:\n  inner:\n    leaf: 1\n  # at inner\nlast: x\n").unwrap()
        else {
            panic!()
        };
        let Entry::Pair(_, Node::Map(top)) = &root[0] else {
            panic!()
        };
        assert_eq!(top.len(), 1, "{top:?}");
        let Entry::Pair(_, Node::Map(inner)) = &top[0] else {
            panic!()
        };
        assert_eq!(
            inner.last(),
            Some(&Entry::Comment(Comment {
                text: " at inner".into(),
                inline: false
            }))
        );
    }

    #[test]
    fn inline_comment_on_empty_list_goes_into_it() {
        let (Node::Map(root), _) = parse("l: [] # note\n").unwrap() else {
            panic!()
        };
        assert_eq!(
            root,
            vec![Entry::Pair(
                "l".into(),
                Node::List(vec![Entry::Comment(Comment {
                    text: " note".into(),
                    inline: false
                })])
            )]
        );
    }

    #[test]
    fn inline_comment_after_quoted_value() {
        let (doc, _) =
            parse("a: \"x\\\" #\" # c1\nb: 'y '' #' # c2\nc: \"multi\n  line\" # c3\n").unwrap();
        let c = |t: &str| {
            Entry::Comment(Comment {
                text: t.into(),
                inline: true,
            })
        };
        let s = |v: &str| Node::Scalar(Scalar::Str(v.into()));
        assert_eq!(
            doc,
            Node::Map(vec![
                Entry::Pair("a".into(), s("x\" #")),
                c(" c1"),
                Entry::Pair("b".into(), s("y ' #")),
                c(" c2"),
                Entry::Pair("c".into(), s("multi line")),
                // Kept; after a multi-line value it counts as own-line.
                Entry::Comment(Comment {
                    text: " c3".into(),
                    inline: false
                }),
            ])
        );
    }

    #[test]
    fn deep_nesting_is_refused() {
        let deep = |n: usize| format!("a: {}{}\n", "[".repeat(n), "]".repeat(n));
        let r = parse(&deep(300));
        let Err(Error::Unsupported(m)) = r else {
            panic!("{r:?}")
        };
        assert!(m.contains("nested more than 256"), "{m}");
        assert!(parse(&deep(200)).is_ok());
    }

    #[test]
    fn deep_aliases_are_refused() {
        let doc = format!(
            "x: &a {}x{}\ny: {}*a{}\n",
            "[".repeat(200),
            "]".repeat(200),
            "[".repeat(100),
            "]".repeat(100)
        );
        assert!(matches!(parse(&doc), Err(Error::Unsupported(_))));
    }

    #[test]
    fn very_deep_nesting_fails_without_a_crash() {
        let doc = format!("a:\n{}x\n", "- ".repeat(10_000));
        assert!(parse(&doc).is_err());
    }
}
