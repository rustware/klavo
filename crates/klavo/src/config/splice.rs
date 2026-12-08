//! Finding, by line, where the `klavo:` entry and each creation rule sit in
//! `.sops.yaml`, so Klavo can replace just those lines.

use crate::Error;
use saphyr_parser::{Event, Parser, Span, SpannedEventReceiver};

/// Top-level entries and the shape of `creation_rules`, by 0-based line.
#[derive(Debug)]
pub struct Layout {
    /// The line of an explicit `---` that starts the document.
    pub doc_start: Option<usize>,
    /// Each top-level key and the line it's on, in file order.
    pub top: Vec<(String, usize)>,
    pub rules: RulesValue,
}

#[derive(Debug, PartialEq)]
pub enum RulesValue {
    Missing,
    /// `creation_rules:` with no value (or `~`).
    Null,
    /// `creation_rules: [ … ]`; whether it's empty.
    Flow {
        empty: bool,
    },
    /// A block sequence: the line of each item's `-`.
    Block {
        items: Vec<usize>,
    },
}

#[derive(Default)]
struct Collector {
    events: Vec<(Event<'static>, Span)>,
}

impl<'i> SpannedEventReceiver<'i> for Collector {
    fn on_event(&mut self, ev: Event<'i>, span: Span) {
        let owned = match ev {
            Event::Scalar(v, style, id, tag) => Event::Scalar(
                v.into_owned().into(),
                style,
                id,
                tag.map(|t| std::borrow::Cow::Owned(t.into_owned())),
            ),
            Event::MappingStart(id, tag) => {
                Event::MappingStart(id, tag.map(|t| std::borrow::Cow::Owned(t.into_owned())))
            }
            Event::SequenceStart(id, tag) => {
                Event::SequenceStart(id, tag.map(|t| std::borrow::Cow::Owned(t.into_owned())))
            }
            Event::StreamStart => Event::StreamStart,
            Event::StreamEnd => Event::StreamEnd,
            Event::DocumentStart(b) => Event::DocumentStart(b),
            Event::DocumentEnd => Event::DocumentEnd,
            Event::Alias(id) => Event::Alias(id),
            Event::MappingEnd => Event::MappingEnd,
            Event::SequenceEnd => Event::SequenceEnd,
            Event::Nothing => Event::Nothing,
        };
        self.events.push((owned, span));
    }
}

fn opens(ev: &Event) -> bool {
    matches!(ev, Event::MappingStart(..) | Event::SequenceStart(..))
}

fn closes(ev: &Event) -> bool {
    matches!(ev, Event::MappingEnd | Event::SequenceEnd)
}

/// Index just past the node starting at `i`.
fn skip(events: &[(Event, Span)], mut i: usize) -> usize {
    let mut depth = 0usize;
    loop {
        let ev = &events[i].0;
        if opens(ev) {
            depth += 1;
        } else if closes(ev) {
            depth -= 1;
        }
        i += 1;
        if depth == 0 {
            return i;
        }
    }
}

/// Lays out a non-blank `.sops.yaml` whose top level is a map.
pub fn layout(text: &str, lines: &[&str]) -> Result<Layout, Error> {
    let mut c = Collector::default();
    Parser::new_from_str(text)
        .load(&mut c, false)
        .map_err(|e| Error::SopsYaml {
            line: Some(e.marker().line()),
            reason: e.info().to_string(),
        })?;
    let ev = &c.events;
    let chars: Vec<char> = text.chars().collect();
    let root = ev
        .iter()
        .position(|(e, _)| matches!(e, Event::MappingStart(..)))
        .ok_or_else(|| Error::SopsYaml {
            line: None,
            reason: "the top level must be a map".into(),
        })?;
    let doc_start = ev[..root].iter().find_map(|(e, span)| match e {
        Event::DocumentStart(true) => Some(span.start.line() - 1),
        _ => None,
    });
    let mut top = Vec::new();
    let mut rules = RulesValue::Missing;
    let mut i = root + 1;
    while !matches!(ev[i].0, Event::MappingEnd) {
        let (key_ev, key_span) = &ev[i];
        let key = match key_ev {
            Event::Scalar(v, ..) => v.to_string(),
            _ => String::new(),
        };
        let key_line = key_span.start.line() - 1;
        top.push((key.clone(), key_line));
        let v = skip(ev, i);
        let end = skip(ev, v);
        if key == "creation_rules" {
            rules = match &ev[v].0 {
                Event::Scalar(s, ..) if s.is_empty() || s == "~" || s == "null" => RulesValue::Null,
                Event::SequenceStart(..) => {
                    let start = ev[v].1.start.index();
                    if chars.get(start) == Some(&'[') {
                        RulesValue::Flow {
                            empty: matches!(ev[v + 1].0, Event::SequenceEnd),
                        }
                    } else {
                        let mut items = Vec::new();
                        let mut j = v + 1;
                        while !matches!(ev[j].0, Event::SequenceEnd) {
                            let mut line = ev[j].1.start.line() - 1;
                            while line > key_line && !lines[line].trim_start().starts_with('-') {
                                line -= 1;
                            }
                            items.push(line);
                            j = skip(ev, j);
                        }
                        RulesValue::Block { items }
                    }
                }
                _ => {
                    return Err(Error::SopsYaml {
                        line: Some(key_line + 1),
                        reason: "creation_rules must be a list".into(),
                    });
                }
            };
        }
        i = end;
    }
    Ok(Layout {
        doc_start,
        top,
        rules,
    })
}

/// The lines of `text` as YAML reads them (ended by `\r\n`, `\r` or
/// `\n`), each with its own ending; the last one's is empty if the text
/// doesn't end with a line break.
pub fn split_lines(text: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        match rest.find(['\r', '\n']) {
            None => {
                out.push((rest, ""));
                break;
            }
            Some(i) => {
                let len = if rest[i..].starts_with("\r\n") { 2 } else { 1 };
                out.push((&rest[..i], &rest[i..i + len]));
                rest = &rest[i + len..];
            }
        }
    }
    out
}

/// Whether a line is blank or a comment (at any indentation).
pub fn blank_or_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.is_empty() || t.starts_with('#')
}

/// Whether a line is blank or a comment starting at column 0.
pub fn loose(line: &str) -> bool {
    line.trim().is_empty() || line.starts_with('#')
}

/// Where the top-level entry starting at `start` ends: before the next key,
/// without the blank lines and column-0 comments just above that key.
pub fn entry_end(layout: &Layout, lines: &[&str], start: usize) -> usize {
    let next = layout
        .top
        .iter()
        .map(|(_, l)| *l)
        .filter(|l| *l > start)
        .min()
        .unwrap_or(lines.len());
    let mut end = next;
    while end > start + 1 && loose(lines[end - 1]) {
        end -= 1;
    }
    end
}

/// The first line of a rule item: its `-` line, plus comment lines directly above.
pub fn item_start(lines: &[&str], dash: usize, floor: usize) -> usize {
    let mut s = dash;
    while s > floor && lines[s - 1].trim_start().starts_with('#') {
        s -= 1;
    }
    s
}
