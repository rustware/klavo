//! The text Klavo writes: its `klavo:` block and its generated rules.

use super::model::Klavo;
use super::sops_yaml::CreationRule;

/// The comment Klavo puts directly above its `klavo:` section.
pub const HEADER: &str = "# Managed by Klavo (https://klavo.dev). Edit with `klavo`, not by hand.";

fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A value as it is when it has the shape of a proof (base64 that starts
/// with the armor's `SSHSIG` magic), which YAML reads back as the same text;
/// anything else quoted. A salt is quoted too, unless it happens to have
/// that shape. Text like `true`, `null` or `123` is also base64, but plain
/// YAML would read it as a bool, null or number.
fn scalar(s: &str) -> String {
    let proof_like = s.starts_with("U1NIU0lH")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
    if proof_like { s.to_string() } else { quoted(s) }
}

/// The header line and the `klavo:` block, one entry per line.
pub fn klavo_lines(k: &Klavo) -> Vec<String> {
    let mut out = vec![
        HEADER.to_string(),
        "klavo:".into(),
        format!("  version: {}", k.version),
    ];
    if k.people.is_empty() {
        out.push("  people: {}".into());
    } else {
        out.push("  people:".into());
        for p in &k.people {
            out.push(format!("    {}:", p.name));
            out.push(format!("      ssh: {}", p.ssh));
            out.push(format!("      age: {}", p.age));
            if let Some(salt) = &p.salt {
                out.push(format!("      salt: {}", scalar(salt.as_str())));
            }
            if let Some(proof) = &p.proof {
                out.push(format!("      proof: {}", scalar(proof)));
            }
        }
    }
    if k.machines.is_empty() {
        out.push("  machines: {}".into());
    } else {
        out.push("  machines:".into());
        for m in &k.machines {
            out.push(format!("    {}:", m.name));
            out.push(format!("      age: {}", m.age));
        }
    }
    if k.groups.is_empty() {
        out.push("  groups: {}".into());
    } else {
        out.push("  groups:".into());
        for g in &k.groups {
            out.push(format!("    {}:", g.name));
            out.push("      paths:".into());
            for p in &g.paths {
                out.push(format!("        - {}", quoted(p)));
            }
            out.push("      members:".into());
            for m in &g.members {
                out.push(format!("        - {m}"));
            }
        }
    }
    if !k.personal.is_empty() {
        out.push("  personal:".into());
        for p in &k.personal {
            out.push(format!("    - {}", quoted(p)));
        }
    }
    out
}

/// One generated rule as a block-sequence item whose dash is at `col`.
pub fn rule_lines(r: &CreationRule, col: usize) -> Vec<String> {
    let dash = " ".repeat(col);
    let body = " ".repeat(col + 2);
    let regex = r
        .path_regex
        .as_deref()
        .unwrap_or_default()
        .replace('\'', "''");
    let mut out = vec![format!("{dash}- path_regex: '{regex}'")];
    if let Some(g) = &r.group {
        out.push(format!("{body}klavo_group: {g}"));
    }
    if let Some(o) = &r.owner {
        out.push(format!("{body}klavo_personal: {o}"));
    }
    match r.age.as_slice() {
        [one] => out.push(format!("{body}age: {one}")),
        many => {
            out.push(format!("{body}age: >-"));
            for (i, a) in many.iter().enumerate() {
                let comma = if i + 1 < many.len() { "," } else { "" };
                out.push(format!("{body}  {a}{comma}"));
            }
        }
    }
    let selectors = [
        ("unencrypted_suffix", &r.rules.unencrypted_suffix),
        ("encrypted_suffix", &r.rules.encrypted_suffix),
        ("unencrypted_regex", &r.rules.unencrypted_regex),
        ("encrypted_regex", &r.rules.encrypted_regex),
        (
            "unencrypted_comment_regex",
            &r.rules.unencrypted_comment_regex,
        ),
        ("encrypted_comment_regex", &r.rules.encrypted_comment_regex),
    ];
    for (key, value) in selectors {
        if let Some(v) = value {
            out.push(format!(
                "{body}{key}: {}",
                crate::sops::format::stores::yaml::double_quoted(v)
            ));
        }
    }
    if r.rules.mac_only_encrypted {
        out.push(format!("{body}mac_only_encrypted: true"));
    }
    out
}
