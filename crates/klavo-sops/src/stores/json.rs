//! JSON, written the way sops (Go's encoding/json, tab-indented) writes it.

use crate::Error;
use crate::tree::{Entry, Node, Scalar};
use serde_json::Value;

/// Parses a JSON document; returns it without its `sops` key, and that key's value.
pub fn parse(src: &str) -> Result<(Node, Option<Node>), Error> {
    let value: Value = serde_json::from_str(src).map_err(|e| Error::Parse {
        line: e.line(),
        message: e.to_string(),
    })?;
    let Value::Object(map) = value else {
        return Err(Error::Unsupported(
            "a JSON file must contain an object".into(),
        ));
    };
    let mut entries = Vec::with_capacity(map.len());
    let mut metadata = None;
    for (k, v) in map {
        if k == "sops" {
            metadata = Some(to_node(v));
        } else {
            entries.push(Entry::Pair(k, to_node(v)));
        }
    }
    Ok((Node::Map(entries), metadata))
}

/// Writes a document (and, if given, its `sops` metadata as the last key).
pub fn emit(doc: &Node, metadata: Option<&Node>) -> String {
    let mut out = String::new();
    match (doc, metadata) {
        (Node::Map(entries), Some(meta)) => {
            let mut all = entries.clone();
            all.push(Entry::Pair("sops".into(), meta.clone()));
            write(&Node::Map(all), 0, &mut out);
        }
        _ => write(doc, 0, &mut out),
    }
    out.push('\n');
    out
}

fn to_node(v: Value) -> Node {
    match v {
        Value::Object(m) => Node::Map(
            m.into_iter()
                .map(|(k, v)| Entry::Pair(k, to_node(v)))
                .collect(),
        ),
        Value::Array(a) => Node::List(a.into_iter().map(|v| Entry::Item(to_node(v))).collect()),
        Value::String(s) => Node::Scalar(Scalar::Str(s)),
        Value::Bool(b) => Node::Scalar(Scalar::Bool(b)),
        Value::Null => Node::Scalar(Scalar::Null),
        Value::Number(n) => Node::Scalar(match n.as_i64() {
            Some(i) => Scalar::Int(i),
            None => Scalar::Float(n.as_f64().unwrap_or(f64::NAN)),
        }),
    }
}

fn write(node: &Node, depth: usize, out: &mut String) {
    match node {
        Node::Scalar(s) => out.push_str(&scalar(s)),
        Node::Map(entries) | Node::List(entries) => {
            let is_map = matches!(node, Node::Map(_));
            let (open, close) = if is_map { ('{', '}') } else { ('[', ']') };
            let items: Vec<&Entry> = entries
                .iter()
                .filter(|e| !matches!(e, Entry::Comment(_)))
                .collect();
            out.push(open);
            if items.is_empty() {
                out.push(close);
                return;
            }
            out.push('\n');
            for (i, entry) in items.iter().enumerate() {
                out.push_str(&"\t".repeat(depth + 1));
                match entry {
                    Entry::Pair(k, v) => {
                        out.push_str(&go_json_string(k));
                        out.push_str(": ");
                        write(v, depth + 1, out);
                    }
                    Entry::Item(v) => write(v, depth + 1, out),
                    Entry::Comment(_) => unreachable!(),
                }
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"\t".repeat(depth));
            out.push(close);
        }
    }
}

fn scalar(s: &Scalar) -> String {
    match s {
        Scalar::Str(v) | Scalar::Time(v) => go_json_string(v),
        Scalar::Int(i) => i.to_string(),
        Scalar::Float(f) => go_json_float(*f),
        Scalar::Bool(b) => b.to_string(),
        Scalar::Null => "null".into(),
    }
}

/// A float the way Go's encoding/json writes it.
fn go_json_float(f: f64) -> String {
    let abs = f.abs();
    if abs == 0.0 || (1e-6..1e21).contains(&abs) {
        return format!("{f}");
    }
    let s = format!("{f:e}");
    let (mantissa, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if exp < 0 {
        format!("{mantissa}e-{}", -exp)
    } else {
        format!("{mantissa}e+{exp:02}")
    }
}

/// A string the way Go's encoding/json writes it (HTML characters escaped).
fn go_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_float_format() {
        assert_eq!(go_json_float(2.5), "2.5");
        assert_eq!(go_json_float(1e21), "1e+21");
        assert_eq!(go_json_float(1e-7), "1e-7");
        assert_eq!(go_json_float(123456789.0), "123456789");
        assert_eq!(go_json_float(-0.000001), "-0.000001");
    }

    #[test]
    fn go_string_escaping() {
        assert_eq!(
            go_json_string("<b>&\"\\\n\t\r"),
            r#""\u003cb\u003e\u0026\"\\\n\t\r""#
        );
        assert_eq!(go_json_string("\u{1}\u{2028}é🐴"), "\"\\u0001\\u2028é🐴\"");
    }

    #[test]
    fn empty_containers_inline() {
        let (doc, _) = parse(r#"{"a": {}, "b": []}"#).unwrap();
        assert_eq!(emit(&doc, None), "{\n\t\"a\": {},\n\t\"b\": []\n}\n");
    }

    #[test]
    fn root_must_be_object() {
        assert!(parse("[1, 2]").is_err());
    }
}
