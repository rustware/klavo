//! Random documents for the live sops suite, from a seeded RNG.

use klavo_sops::{Comment, Entry, Format, Node, Scalar};
use rand::Rng;
use rand::rngs::StdRng;

const WORDS: [&str; 12] = [
    "alpha", "beta", "gamma", "delta", "host", "port", "token", "password", "db", "api", "region",
    "user",
];

/// Pieces strings are made of: spaces, `#`, `:`, quotes, Unicode, newlines,
/// and text that reads as another type when unquoted.
const PIECES: [&str; 16] = [
    "plain",
    "with space",
    "hash # inside",
    "colon: inside",
    "it's",
    "say \"hi\"",
    "žluťoučký kůň",
    "🐴",
    "line\nbreak",
    "true",
    "42",
    "1.5",
    "null",
    " padded ",
    "-dash",
    "x:y",
];

/// A random document for `format`.
pub fn document(rng: &mut StdRng, format: Format) -> Node {
    match format {
        Format::Dotenv => dotenv(rng),
        Format::Json => map(rng, 0, false),
        Format::Yaml => map(rng, 0, true),
        Format::Ini | Format::Binary => unreachable!("no generator for {format:?}"),
    }
}

fn key(rng: &mut StdRng, used: &[String], upper: bool) -> String {
    loop {
        let mut k = WORDS[rng.gen_range(0..WORDS.len())].to_string();
        if rng.gen_bool(0.2) {
            k.push_str("_unencrypted");
        } else if rng.gen_bool(0.3) {
            k = format!("{k}_{}", rng.gen_range(0..100));
        }
        if upper {
            k = k.to_uppercase().replace("_UNENCRYPTED", "_unencrypted");
        }
        if !used.contains(&k) {
            return k;
        }
    }
}

fn map(rng: &mut StdRng, depth: usize, comments: bool) -> Node {
    let n = if depth == 0 {
        rng.gen_range(1..6)
    } else {
        rng.gen_range(0..5)
    };
    let mut used = Vec::new();
    let mut entries = Vec::new();
    for _ in 0..n {
        let k = key(rng, &used, false);
        used.push(k.clone());
        if comments && rng.gen_bool(0.2) {
            entries.push(comment(rng, false));
        }
        let value = node(rng, depth + 1, comments);
        let scalar = matches!(value, Node::Scalar(_));
        entries.push(Entry::Pair(k, value));
        if comments && scalar && rng.gen_bool(0.2) {
            entries.push(comment(rng, true));
        }
    }
    Node::Map(entries)
}

fn list(rng: &mut StdRng, depth: usize, comments: bool) -> Node {
    let n = rng.gen_range(0..4);
    let mut entries = Vec::new();
    for _ in 0..n {
        if comments && rng.gen_bool(0.15) {
            entries.push(comment(rng, false));
        }
        let value = node(rng, depth + 1, comments);
        let scalar = matches!(value, Node::Scalar(_));
        entries.push(Entry::Item(value));
        if comments && scalar && rng.gen_bool(0.15) {
            entries.push(comment(rng, true));
        }
    }
    Node::List(entries)
}

fn node(rng: &mut StdRng, depth: usize, comments: bool) -> Node {
    if depth >= 4 {
        return Node::Scalar(scalar(rng, comments));
    }
    match rng.gen_range(0..10) {
        0 | 1 => map(rng, depth, comments),
        2 => list(rng, depth, comments),
        _ => Node::Scalar(scalar(rng, comments)),
    }
}

fn comment(rng: &mut StdRng, inline: bool) -> Entry {
    Entry::Comment(Comment {
        text: format!(" note {}", rng.gen_range(0..1000)),
        inline,
    })
}

fn text(rng: &mut StdRng, pieces: &[&str]) -> String {
    let n = rng.gen_range(0..4);
    (0..n)
        .map(|_| pieces[rng.gen_range(0..pieces.len())])
        .collect::<Vec<_>>()
        .join(" ")
}

/// Integers stay within ±2^53, which every sops store reads exactly. YAML
/// also gets timestamps.
fn scalar(rng: &mut StdRng, yaml: bool) -> Scalar {
    if yaml && rng.gen_bool(0.05) {
        let (y, mo, d) = (
            rng.gen_range(1990..2100),
            rng.gen_range(1..13),
            rng.gen_range(1..29),
        );
        return Scalar::Time(match rng.gen_range(0..3) {
            0 => format!("{y:04}-{mo:02}-{d:02}T00:00:00Z"),
            1 => format!(
                "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
                rng.gen_range(0..24),
                rng.gen_range(0..60),
                rng.gen_range(0..60)
            ),
            _ => format!("{y:04}-{mo:02}-{d:02}T12:30:00.5-05:00"),
        });
    }
    match rng.gen_range(0..10) {
        0 => Scalar::Int(rng.gen_range(-(1i64 << 53)..(1i64 << 53))),
        1 => Scalar::Int(rng.gen_range(-1000..1000)),
        // Never integral: go-yaml writes 2.0 as `2`, which reads back as an int.
        2 => Scalar::Float(f64::from(2 * rng.gen_range(-50_000i32..50_000) + 1) / 8.0),
        3 => Scalar::Bool(rng.gen_bool(0.5)),
        4 => Scalar::Null,
        _ => Scalar::Str(text(rng, &PIECES)),
    }
}

/// A flat map of strings: dotenv has no nesting or types. Values hold no
/// backslashes (dotenv's `\n` escape) and no newlines at the ends.
fn dotenv(rng: &mut StdRng) -> Node {
    let n = rng.gen_range(1..8);
    let mut used = Vec::new();
    let mut entries = Vec::new();
    for _ in 0..n {
        let k = key(rng, &used, true);
        used.push(k.clone());
        if rng.gen_bool(0.2) {
            entries.push(comment(rng, false));
        }
        let pieces: Vec<&str> = PIECES
            .iter()
            .copied()
            .filter(|p| !p.starts_with(' '))
            .collect();
        entries.push(Entry::Pair(
            k,
            Node::Scalar(Scalar::Str(text(rng, &pieces))),
        ));
    }
    Node::Map(entries)
}
