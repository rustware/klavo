//! Building the tree from YAML events, with comments put where sops puts them.

use super::comments::{self, Found};
use crate::Error;
use crate::cipher::is_enc;
use crate::tree::{Comment, Entry, Node, Scalar};
use saphyr_parser::{Event, Parser, ScalarStyle, Span, SpannedEventReceiver};
use std::collections::{HashMap, VecDeque};

/// Parses a YAML document; returns it without its `sops` key, and that key's value.
pub fn parse(src: &str) -> Result<(Node, Option<Node>), Error> {
    let mut collector = Collector::default();
    Parser::new_from_str(src)
        .load(&mut collector, true)
        .map_err(|e| Error::Parse {
            line: e.marker().line(),
            message: e.info().to_string(),
        })?;
    let masked: Vec<(usize, usize)> = collector
        .events
        .iter()
        .filter(|(ev, _)| matches!(ev, Ev::Scalar { .. } | Ev::Alias(_)))
        .map(|(_, span)| (span.start.index(), span.end.index()))
        .collect();
    let mut builder = Builder {
        events: collector.events,
        pos: 0,
        comments: comments::find(src, &masked).into(),
        anchors: HashMap::new(),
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
    anchors: HashMap<usize, Node>,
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
                    root = Some(self.node(ev, span)?);
                }
                _ => {}
            }
        }
        Ok(match root {
            Some(Node::Scalar(Scalar::Null)) | None => Node::Map(Vec::new()),
            Some(n) => n,
        })
    }

    fn node(&mut self, ev: Ev, span: Span) -> Result<Node, Error> {
        let (node, anchor) = match ev {
            Ev::Scalar {
                value,
                style,
                anchor,
                tag,
            } => (Node::Scalar(resolve(&value, style, tag.as_deref())), anchor),
            Ev::Alias(id) => {
                let n = self.anchors.get(&id).cloned().ok_or_else(|| Error::Parse {
                    line: span.start.line(),
                    message: "alias to an unknown anchor".into(),
                })?;
                (n, 0)
            }
            Ev::MapStart { anchor } => (self.container(true)?, anchor),
            Ev::SeqStart { anchor } => (self.container(false)?, anchor),
            _ => {
                return Err(Error::Parse {
                    line: span.start.line(),
                    message: "unexpected YAML event".into(),
                });
            }
        };
        if anchor != 0 {
            self.anchors.insert(anchor, node.clone());
        }
        Ok(node)
    }

    fn container(&mut self, is_map: bool) -> Result<Node, Error> {
        let start_col = self.events[self.pos - 1].1.start.col();
        let mut entries = Vec::new();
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
                        entries.push(comment(c));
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
                let value = self.node(vev, vspan)?;
                entries.push(Entry::Pair(key, value));
            } else {
                match self.node(ev, span)? {
                    Node::Scalar(Scalar::Str(s)) if is_enc(&s) && s.ends_with(",type:comment]") => {
                        entries.push(Entry::Comment(Comment {
                            text: s,
                            inline: false,
                        }));
                    }
                    value => entries.push(Entry::Item(value)),
                }
            }
            if let Some(c) = self.comments.front() {
                if c.inline && c.line == start.line() && c.index > start.index() {
                    let c = self.comments.pop_front().unwrap();
                    entries.push(Entry::Comment(Comment {
                        text: c.text,
                        inline: true,
                    }));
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

/// An own-line comment (one taken as a head or trailing comment is never inline).
fn comment(c: Found) -> Entry {
    Entry::Comment(Comment {
        text: c.text,
        inline: false,
    })
}

/// Resolves a scalar the way go-yaml v3 does for sops.
fn resolve(value: &str, style: ScalarStyle, tag: Option<&str>) -> Scalar {
    if style != ScalarStyle::Plain || tag == Some("str") {
        return Scalar::Str(value.to_string());
    }
    match value {
        "" | "~" | "null" | "Null" | "NULL" => return Scalar::Null,
        "true" | "True" | "TRUE" => return Scalar::Bool(true),
        "false" | "False" | "FALSE" => return Scalar::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Scalar::Float(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return Scalar::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Scalar::Float(f64::NAN),
        _ => {}
    }
    if let Some(n) = integer(value) {
        return n;
    }
    if is_float(value) {
        if let Ok(f) = value.parse::<f64>() {
            if f.is_finite() {
                return Scalar::Float(f);
            }
        }
    }
    Scalar::Str(value.to_string())
}

fn integer(v: &str) -> Option<Scalar> {
    let (radix, digits) = if let Some(d) = v.strip_prefix("0x") {
        (16, d)
    } else if let Some(d) = v.strip_prefix("0o") {
        (8, d)
    } else if let Some(d) = v.strip_prefix("0b") {
        (2, d)
    } else {
        let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some(match v.parse::<i64>() {
            Ok(i) => Scalar::Int(i),
            Err(_) => Scalar::Float(v.parse::<f64>().ok()?),
        });
    };
    if digits.is_empty() {
        return None;
    }
    match i64::from_str_radix(digits, radix) {
        Ok(i) => Some(Scalar::Int(i)),
        Err(_) => u64::from_str_radix(digits, radix)
            .ok()
            .map(|u| Scalar::Float(u as f64)),
    }
}

fn is_float(v: &str) -> bool {
    let s = v.strip_prefix(['-', '+']).unwrap_or(v);
    let (mantissa, exponent) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some((a, b)) => {
            (!a.is_empty() || !b.is_empty())
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
        }
        None => !mantissa.is_empty() && mantissa.bytes().all(|c| c.is_ascii_digit()),
    };
    let exponent_ok = exponent.is_none_or(|e| {
        let e = e.strip_prefix(['-', '+']).unwrap_or(e);
        !e.is_empty() && e.bytes().all(|c| c.is_ascii_digit())
    });
    mantissa_ok && exponent_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Comment, Entry, Node, Scalar};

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
}
