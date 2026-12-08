//! Reading `.sops.yaml`: the `klavo:` section and every creation rule, as
//! sops reads them.

use super::glob::glob_to_regex;
use super::model::{Group, Klavo, Machine, Person};
use crate::Error;
use klavo_sops::{Entry, Node, Rules, Scalar};

/// One entry of `creation_rules`.
#[derive(Clone, Debug, PartialEq)]
pub struct CreationRule {
    /// `None` when absent or empty: the rule matches every file.
    pub path_regex: Option<String>,
    /// Age recipients, from a comma-separated string or a list.
    pub age: Vec<String>,
    /// Whether the rule uses anything but plain age recipients (KMS, PGP,
    /// key groups, Vault, …).
    pub other_keys: bool,
    /// Which values are encrypted.
    pub rules: Rules,
    /// The group that generated this rule (`klavo_group`), if any.
    pub group: Option<String>,
}

/// A parsed `.sops.yaml`.
#[derive(Clone, Debug)]
pub struct SopsYaml {
    text: String,
    klavo: Option<Klavo>,
    rules: Vec<CreationRule>,
}

const OTHER_KEYS: [&str; 8] = [
    "kms",
    "pgp",
    "gcp_kms",
    "azure_keyvault",
    "hc_vault_transit_uri",
    "hckms",
    "key_groups",
    "shamir_threshold",
];

fn err(reason: impl Into<String>) -> Error {
    Error::SopsYaml {
        line: None,
        reason: reason.into(),
    }
}

fn pairs(node: &Node) -> Option<impl Iterator<Item = (&str, &Node)>> {
    match node {
        Node::Map(es) => Some(es.iter().filter_map(|e| match e {
            Entry::Pair(k, v) => Some((k.as_str(), v)),
            _ => None,
        })),
        _ => None,
    }
}

fn items(node: &Node) -> Option<impl Iterator<Item = &Node>> {
    match node {
        Node::List(es) => Some(es.iter().filter_map(|e| match e {
            Entry::Item(v) => Some(v),
            _ => None,
        })),
        _ => None,
    }
}

fn get<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    pairs(node)?.find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn string(node: &Node, what: &str) -> Result<String, Error> {
    match node {
        Node::Scalar(Scalar::Str(s)) => Ok(s.clone()),
        Node::Scalar(Scalar::Int(i)) => Ok(i.to_string()),
        _ => Err(err(format!("{what} must be text"))),
    }
}

fn opt_string(node: &Node, key: &str, what: &str) -> Result<Option<String>, Error> {
    match get(node, key) {
        None | Some(Node::Scalar(Scalar::Null)) => Ok(None),
        Some(v) => string(v, what).map(Some),
    }
}

fn present(node: Option<&Node>) -> bool {
    match node {
        None | Some(Node::Scalar(Scalar::Null)) => false,
        Some(Node::Scalar(Scalar::Str(s))) => !s.is_empty(),
        Some(Node::Scalar(Scalar::Int(0))) => false,
        Some(Node::List(es)) | Some(Node::Map(es)) => !es.is_empty(),
        Some(_) => true,
    }
}

fn age_list(node: Option<&Node>) -> Result<Vec<String>, Error> {
    match node {
        None | Some(Node::Scalar(Scalar::Null)) => Ok(Vec::new()),
        Some(Node::Scalar(Scalar::Str(s))) => Ok(s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()),
        Some(list @ Node::List(_)) => items(list)
            .into_iter()
            .flatten()
            .map(|v| string(v, "an age recipient").map(|s| s.trim().to_string()))
            .collect(),
        Some(_) => Err(err("`age` must be text or a list")),
    }
}

fn creation_rule(i: usize, node: &Node) -> Result<CreationRule, Error> {
    let what = |field: &str| format!("creation rule {}: `{field}`", i + 1);
    if pairs(node).is_none() {
        return Err(err(format!("creation rule {} isn't a map", i + 1)));
    }
    let s = |key: &str| opt_string(node, key, &what(key));
    let mac_only_encrypted = match get(node, "mac_only_encrypted") {
        None | Some(Node::Scalar(Scalar::Null)) => false,
        Some(Node::Scalar(Scalar::Bool(b))) => *b,
        Some(_) => {
            return Err(err(format!(
                "{} must be true or false",
                what("mac_only_encrypted")
            )));
        }
    };
    Ok(CreationRule {
        path_regex: s("path_regex")?.filter(|r| !r.is_empty()),
        age: age_list(get(node, "age"))?,
        other_keys: OTHER_KEYS.iter().any(|k| present(get(node, k))),
        rules: Rules {
            unencrypted_suffix: s("unencrypted_suffix")?.filter(|v| !v.is_empty()),
            encrypted_suffix: s("encrypted_suffix")?.filter(|v| !v.is_empty()),
            unencrypted_regex: s("unencrypted_regex")?.filter(|v| !v.is_empty()),
            encrypted_regex: s("encrypted_regex")?.filter(|v| !v.is_empty()),
            unencrypted_comment_regex: s("unencrypted_comment_regex")?.filter(|v| !v.is_empty()),
            encrypted_comment_regex: s("encrypted_comment_regex")?.filter(|v| !v.is_empty()),
            mac_only_encrypted,
        },
        group: s("klavo_group")?,
    })
}

fn only_fields(node: &Node, allowed: &[&str], what: &str) -> Result<(), Error> {
    let Some(ps) = pairs(node) else {
        return Err(err(format!("{what} must be a map")));
    };
    for (k, _) in ps {
        if !allowed.contains(&k) {
            return Err(err(format!("{what} has an unknown field `{k}`")));
        }
    }
    Ok(())
}

fn named<'a>(node: Option<&'a Node>, what: &str) -> Result<Vec<(&'a str, &'a Node)>, Error> {
    match node {
        None | Some(Node::Scalar(Scalar::Null)) => Ok(Vec::new()),
        Some(n) => Ok(pairs(n)
            .ok_or_else(|| err(format!("klavo.{what} must be a map")))?
            .collect()),
    }
}

fn names(node: Option<&Node>, what: &str) -> Result<Vec<String>, Error> {
    match node {
        None | Some(Node::Scalar(Scalar::Null)) => Ok(Vec::new()),
        Some(list @ Node::List(_)) => items(list)
            .into_iter()
            .flatten()
            .map(|v| string(v, what))
            .collect(),
        Some(_) => Err(err(format!("{what} must be a list"))),
    }
}

fn klavo_section(node: &Node) -> Result<Klavo, Error> {
    only_fields(node, &["version", "people", "machines", "groups"], "klavo")?;
    let version = match get(node, "version") {
        Some(Node::Scalar(Scalar::Int(v))) if *v > 0 => u32::try_from(*v).unwrap_or(u32::MAX),
        _ => return Err(err("klavo.version must be a positive number")),
    };
    let mut k = Klavo {
        version,
        people: Vec::new(),
        machines: Vec::new(),
        groups: Vec::new(),
    };
    for (name, p) in named(get(node, "people"), "people")? {
        let what = format!("klavo.people.{name}");
        only_fields(p, &["ssh", "age"], &what)?;
        let field = |f: &str| {
            opt_string(p, f, &format!("{what}.{f}"))?
                .ok_or_else(|| err(format!("{what} has no `{f}`")))
        };
        k.people.push(Person {
            name: name.into(),
            ssh: field("ssh")?,
            age: field("age")?,
        });
    }
    for (name, m) in named(get(node, "machines"), "machines")? {
        let what = format!("klavo.machines.{name}");
        only_fields(m, &["age"], &what)?;
        k.machines.push(Machine {
            name: name.into(),
            age: opt_string(m, "age", &what)?.ok_or_else(|| err(format!("{what} has no `age`")))?,
        });
    }
    for (name, g) in named(get(node, "groups"), "groups")? {
        let what = format!("klavo.groups.{name}");
        only_fields(g, &["paths", "members"], &what)?;
        k.groups.push(Group {
            name: name.into(),
            paths: names(get(g, "paths"), &format!("{what}.paths"))?,
            members: names(get(g, "members"), &format!("{what}.members"))?,
        });
    }
    k.validate()?;
    Ok(k)
}

/// The rules Klavo generates for its groups: one per group path, in order.
pub fn generated_rules(klavo: &Klavo) -> Vec<CreationRule> {
    let mut out = Vec::new();
    for g in &klavo.groups {
        for p in &g.paths {
            out.push(CreationRule {
                path_regex: glob_to_regex(p).ok(),
                age: klavo.recipients(&g.name),
                other_keys: false,
                rules: Rules::default(),
                group: Some(g.name.clone()),
            });
        }
    }
    out
}

impl SopsYaml {
    pub fn parse(text: &str) -> Result<SopsYaml, Error> {
        let blank = text.lines().all(|l| {
            let l = l.trim();
            l.is_empty() || l.starts_with('#') || l == "---"
        });
        let tree = if blank {
            Node::Map(Vec::new())
        } else {
            klavo_sops::stores::yaml::parse(text)
                .map_err(|e| match e {
                    klavo_sops::Error::Parse { line, message } => Error::SopsYaml {
                        line: Some(line),
                        reason: message,
                    },
                    other => err(other.to_string()),
                })?
                .0
        };
        let klavo = match get(&tree, "klavo") {
            None => None,
            Some(node) => Some(klavo_section(node)?),
        };
        let rules = match get(&tree, "creation_rules") {
            None | Some(Node::Scalar(Scalar::Null)) => Vec::new(),
            Some(list @ Node::List(_)) => items(list)
                .into_iter()
                .flatten()
                .enumerate()
                .map(|(i, r)| creation_rule(i, r))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(err("creation_rules must be a list")),
        };
        Ok(SopsYaml {
            text: text.to_string(),
            klavo,
            rules,
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// The `klavo:` section, already validated.
    pub fn klavo(&self) -> Option<&Klavo> {
        self.klavo.as_ref()
    }

    pub fn rules(&self) -> &[CreationRule] {
        &self.rules
    }

    /// The rule sops would use for a `/`-separated path relative to the
    /// directory of `.sops.yaml`: the first that matches.
    pub fn rule_for(&self, path: &str) -> Result<Option<&CreationRule>, Error> {
        for (index, r) in self.rules.iter().enumerate() {
            let Some(re) = &r.path_regex else {
                return Ok(Some(r));
            };
            let re = regex::Regex::new(re).map_err(|e| Error::BadRegex {
                index,
                reason: e.to_string(),
            })?;
            if re.is_match(path) {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// Whether the rules tagged with a group are exactly the ones Klavo
    /// would generate, and come before every other rule.
    pub fn generated_up_to_date(&self) -> bool {
        let tagged = self.rules.iter().take_while(|r| r.group.is_some()).count();
        if self.rules[tagged..].iter().any(|r| r.group.is_some()) {
            return false;
        }
        let expected = self.klavo.as_ref().map(generated_rules).unwrap_or_default();
        self.rules[..tagged] == expected[..]
    }
}
