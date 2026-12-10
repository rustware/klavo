//! dotenv (`KEY=value` lines), written the way sops writes it.

use super::yaml::MAX_DEPTH;
use crate::sops::format::Error;
use crate::sops::format::tree::{Comment, Entry, Node, Scalar};

const META_PREFIX: &str = "sops_";

/// Parses `KEY=value` lines. Values are kept raw (quotes included), with `\n`
/// read as a newline. The `sops_*` lines are rebuilt into a metadata node.
pub(crate) fn parse(src: &str) -> Result<(Node, Option<Node>), Error> {
    let mut entries = Vec::new();
    let mut meta = Node::Map(Vec::new());
    let mut has_meta = false;
    for (i, line) in src.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(text) = line.strip_prefix('#') {
            entries.push(Entry::Comment(Comment {
                text: text.to_string(),
                inline: false,
            }));
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(Error::Parse {
                line: i + 1,
                message: "expected KEY=value".into(),
            });
        };
        let value = value.replace("\\n", "\n");
        if let Some(flat) = key.strip_prefix(META_PREFIX) {
            insert_flat(&mut meta, flat, value).map_err(|message| Error::Parse {
                line: i + 1,
                message,
            })?;
            has_meta = true;
        } else {
            entries.push(Entry::Pair(
                key.to_string(),
                Node::Scalar(Scalar::Str(value)),
            ));
        }
    }
    Ok((Node::Map(entries), has_meta.then_some(meta)))
}

/// Writes a plaintext document's `KEY=value` lines.
pub(crate) fn emit(doc: &Node) -> String {
    let mut out = String::new();
    if let Node::Map(entries) = doc {
        for entry in entries {
            match entry {
                Entry::Comment(c) => line(&mut out, &format!("#{}", c.text)),
                Entry::Pair(k, Node::Scalar(s)) => line(&mut out, &format!("{k}={}", text(s))),
                Entry::Pair(..) | Entry::Item(_) => {}
            }
        }
    }
    out
}

fn line(out: &mut String, s: &str) {
    out.push_str(s);
    out.push('\n');
}

fn text(s: &Scalar) -> String {
    let raw = match s {
        Scalar::Null => String::new(),
        Scalar::Bool(b) => b.to_string(),
        other => String::from_utf8_lossy(&other.sops_bytes()).into_owned(),
    };
    raw.replace('\n', "\\n")
}

/// Inserts `age__list_0__map_enc` = value into a metadata map.
fn insert_flat(root: &mut Node, flat: &str, value: String) -> Result<(), String> {
    let mut parts = flat.split("__");
    let first = parts
        .next()
        .filter(|p| !p.is_empty())
        .ok_or("empty sops key")?;
    let rest: Vec<&str> = parts.collect();
    if rest.len() > MAX_DEPTH {
        return Err("a sops key nested too deep".into());
    }
    let Node::Map(entries) = root else {
        return Err("metadata root isn't a map".into());
    };
    let slot = map_slot(entries, first, rest.first().copied());
    insert_path(slot, &rest, value)
}

fn insert_path(node: &mut Node, path: &[&str], value: String) -> Result<(), String> {
    let Some((head, tail)) = path.split_first() else {
        *node = Node::Scalar(Scalar::Str(value));
        return Ok(());
    };
    let next_kind = tail.first().copied();
    if let Some(key) = head.strip_prefix("map_") {
        let Node::Map(entries) = node else {
            return Err(format!("`{head}` under a non-map"));
        };
        insert_path(map_slot(entries, key, next_kind), tail, value)
    } else if let Some(index) = head.strip_prefix("list_") {
        let index: usize = index
            .parse()
            .map_err(|_| format!("bad list index `{head}`"))?;
        let Node::List(items) = node else {
            return Err(format!("`{head}` under a non-list"));
        };
        // sops writes list indexes in order; anything else is damage (and a
        // huge index must not allocate a huge list).
        if index > items.len() {
            return Err(format!("list index `{head}` skips ahead"));
        }
        if index == items.len() {
            items.push(Entry::Item(empty_for(next_kind)));
        }
        let Entry::Item(slot) = &mut items[index] else {
            unreachable!()
        };
        insert_path(slot, tail, value)
    } else {
        Err(format!("unknown segment `{head}`"))
    }
}

fn map_slot<'a>(entries: &'a mut Vec<Entry>, key: &str, next_kind: Option<&str>) -> &'a mut Node {
    let pos = entries
        .iter()
        .position(|e| matches!(e, Entry::Pair(k, _) if k == key));
    let pos = pos.unwrap_or_else(|| {
        entries.push(Entry::Pair(key.to_string(), empty_for(next_kind)));
        entries.len() - 1
    });
    let Entry::Pair(_, v) = &mut entries[pos] else {
        unreachable!()
    };
    v
}

fn empty_for(next: Option<&str>) -> Node {
    match next {
        Some(s) if s.starts_with("list_") => Node::List(Vec::new()),
        Some(_) => Node::Map(Vec::new()),
        None => Node::Scalar(Scalar::Null),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_lines_are_unflattened() {
        let src = "A=1\nsops_age__list_0__map_enc=x\\ny\nsops_age__list_0__map_recipient=age1\nsops_lastmodified=t\nsops_mac=m\nsops_version=3.13.3\n";
        let (doc, meta) = parse(src).unwrap();
        let m = crate::sops::format::Metadata::from_node(&meta.unwrap()).unwrap();
        assert_eq!(m.age[0].enc, "x\ny");
        assert_eq!(m.age[0].recipient, "age1");
        assert_eq!(emit(&doc), "A=1\n");
    }

    #[test]
    fn line_without_equals_is_error() {
        assert!(matches!(
            parse("A=1\nnonsense\n"),
            Err(Error::Parse { line: 2, .. })
        ));
    }

    #[test]
    fn blank_lines_are_skipped() {
        let (doc, _) = parse("\nA=1\n\n").unwrap();
        assert_eq!(emit(&doc), "A=1\n");
    }

    #[test]
    fn list_indexes_must_follow_each_other() {
        let src = "A=1\nsops_age__list_20000000__map_enc=x\nsops_version=3.13.3\n";
        assert!(parse(src).is_err());
    }

    #[test]
    fn deep_metadata_keys_are_refused() {
        let src = format!("sops_a{}=x\n", "__map_a".repeat(300));
        assert!(matches!(parse(&src), Err(Error::Parse { .. })));
    }
}
