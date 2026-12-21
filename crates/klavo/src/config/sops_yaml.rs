//! Reading `.sops.yaml`: the `klavo:` section and every creation rule, as
//! sops reads them.

use super::glob::glob_to_regex;
use super::model::{Group, Klavo, Machine, Person};
use super::render::{HEADER, klavo_lines, rule_lines};
use super::splice::{
    Layout, RulesValue, blank_or_comment, entry_end, item_start, layout, split_lines,
};
use crate::Error;
use crate::sops::format::{Entry, Error as FormatError, Node, Rules, Scalar};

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
    /// The person or machine whose personal folder this rule is for
    /// (`klavo_personal`), if any.
    pub owner: Option<String>,
}

impl CreationRule {
    /// Whether Klavo generated it: for a group or a personal folder.
    pub fn managed(&self) -> bool {
        self.group.is_some() || self.owner.is_some()
    }
}

/// A parsed `.sops.yaml`.
#[derive(Clone, Debug)]
pub struct SopsYaml {
    text: String,
    tree: Node,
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
        reason: crate::term::clean_line(&reason.into()).into_owned(),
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
        owner: s("klavo_personal")?,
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
            // Strictly text: `007` would read back as 7, so Klavo writes
            // nothing YAML could take for a number, and accepts nothing
            // that isn't written as text.
            .map(|v| match v {
                Node::Scalar(Scalar::Str(s)) => Ok(s.clone()),
                _ => Err(err(format!("{what} must be a list of names"))),
            })
            .collect(),
        Some(_) => Err(err(format!("{what} must be a list"))),
    }
}

/// The `klavo:` section, checked whole, or without the overlap check when
/// `overlaps` is false.
fn klavo_section(node: &Node, overlaps: bool) -> Result<Klavo, Error> {
    only_fields(
        node,
        &["version", "people", "machines", "groups", "personal"],
        "klavo",
    )?;
    let version = match get(node, "version") {
        Some(Node::Scalar(Scalar::Int(v))) if *v > 0 => u32::try_from(*v).unwrap_or(u32::MAX),
        _ => return Err(err("klavo.version must be a positive number")),
    };
    let mut k = Klavo {
        version,
        people: Vec::new(),
        machines: Vec::new(),
        groups: Vec::new(),
        personal: names(get(node, "personal"), "klavo.personal")?,
    };
    for (name, p) in named(get(node, "people"), "people")? {
        let what = format!("klavo.people.{name}");
        only_fields(p, &["ssh", "age", "salt", "proof"], &what)?;
        let field = |f: &str| {
            opt_string(p, f, &format!("{what}.{f}"))?
                .ok_or_else(|| err(format!("{what} has no `{f}`")))
        };
        k.people.push(Person {
            name: name.into(),
            ssh: field("ssh")?,
            age: field("age")?,
            salt: match opt_string(p, "salt", &format!("{what}.salt"))?.filter(|v| !v.is_empty())
            {
                None => None,
                Some(text) => Some(crate::key::Salt::parse(&text).ok_or_else(|| {
                    err(format!(
                        "{what}.salt isn't a Klavo salt (22 characters of base64url): restore that line if you have an earlier copy of .sops.yaml (git's history may have one), which keeps {name}'s age key; otherwise delete the line, then {name} runs `klavo onboard` to list a new one"
                    ))
                })?),
            },
            // Checked where it matters (`sync`, `status`), so that a
            // missing or broken one can be named and put right.
            proof: opt_string(p, "proof", &format!("{what}.proof"))?.filter(|v| !v.is_empty()),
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
    if overlaps {
        k.validate()?;
    } else {
        k.validate_entries()?;
    }
    Ok(k)
}

/// New encryption selectors for every generated rule of a group, such as
/// [`Rules::kubernetes`]. Each rule keeps its `mac_only_encrypted`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRules {
    pub group: String,
    pub selectors: Rules,
}

/// The rules Klavo generates: one per group path, in order, then one per
/// person or machine and personal pattern.
pub fn generated_rules(klavo: &Klavo) -> Vec<CreationRule> {
    generated_keeping(klavo, None, &[], &[])
}

/// [`generated_rules`], where a group that is in `before` (the `klavo:`
/// section as it is now) keeps the encryption selectors and
/// `mac_only_encrypted` of its tagged rule in `current` for the same path,
/// or of its first tagged rule for a path that is new. A group in `set`
/// takes the selectors given there instead. Personal rules keep theirs the
/// same way, when `before` has personal folders.
fn generated_keeping(
    klavo: &Klavo,
    before: Option<&Klavo>,
    current: &[CreationRule],
    set: &[GroupRules],
) -> Vec<CreationRule> {
    let keep = |tagged: &[&CreationRule], path_regex: &Option<String>| {
        tagged
            .iter()
            .find(|r| &r.path_regex == path_regex)
            .or(tagged.first())
            .map(|r| r.rules.clone())
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for g in &klavo.groups {
        let existed = before.is_some_and(|b| b.groups.iter().any(|o| o.name == g.name));
        let tagged: Vec<&CreationRule> = current
            .iter()
            .filter(|r| existed && r.group.as_deref() == Some(g.name.as_str()))
            .collect();
        let selectors = set.iter().find(|s| s.group == g.name).map(|s| &s.selectors);
        let age = klavo.recipients(&g.name);
        for glob in &g.paths {
            let path_regex = glob_to_regex(glob).ok();
            let kept = keep(&tagged, &path_regex);
            out.push(CreationRule {
                path_regex,
                age: age.clone(),
                other_keys: false,
                rules: match selectors {
                    Some(s) => kept.with_selectors(s),
                    None => kept,
                },
                group: Some(g.name.clone()),
                owner: None,
            });
        }
    }
    let existed = before.is_some_and(|b| !b.personal.is_empty());
    let personal: Vec<&CreationRule> = current
        .iter()
        .filter(|r| existed && r.owner.is_some())
        .collect();
    for (glob, owner, age) in klavo.personal_rules() {
        let path_regex = glob_to_regex(&glob).ok();
        let theirs: Vec<&CreationRule> = personal
            .iter()
            .copied()
            .filter(|r| r.owner.as_deref() == Some(owner.as_str()))
            .collect();
        let kept = if theirs.is_empty() {
            keep(&personal, &None)
        } else {
            keep(&theirs, &path_regex)
        };
        out.push(CreationRule {
            path_regex,
            age: vec![age],
            other_keys: false,
            rules: kept,
            group: None,
            owner: Some(owner),
        });
    }
    out
}

impl SopsYaml {
    pub fn parse(text: &str) -> Result<SopsYaml, Error> {
        SopsYaml::read(text, true)
    }

    /// Like [`SopsYaml::parse`], for a version from git's history: whether
    /// groups' paths overlap isn't checked, so an old version that can't
    /// be loaded today still lists who it held.
    pub fn parse_history(text: &str) -> Result<SopsYaml, Error> {
        SopsYaml::read(text, false)
    }

    fn read(text: &str, overlaps: bool) -> Result<SopsYaml, Error> {
        if let Some((line, c)) = crate::sops::format::stores::yaml::sops_line_break(text) {
            return Err(Error::SopsYaml {
                line: Some(line),
                reason: format!(
                    "it holds a U+{:04X} character, which sops reads as a line break and Klavo doesn't: remove it",
                    c as u32
                ),
            });
        }
        let blank = split_lines(text).iter().all(|(l, _)| {
            let l = l.trim_start_matches('\u{feff}').trim();
            l.is_empty() || l.starts_with('#') || l == "---"
        });
        let tree = if blank {
            Node::Map(Vec::new())
        } else {
            crate::sops::format::stores::yaml::parse(text)
                .map_err(|e| match e {
                    FormatError::Parse { line, message } => Error::SopsYaml {
                        line: Some(line),
                        reason: crate::term::clean_line(&message).into_owned(),
                    },
                    other => err(other.to_string()),
                })?
                .0
        };
        let klavo = match get(&tree, "klavo") {
            None => None,
            Some(node) => Some(klavo_section(node, overlaps)?),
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
            tree,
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

    /// The encryption rules of a group's first generated rule, as written
    /// (no selector means sops's default). `None` when it has none.
    pub fn group_rules(&self, group: &str) -> Option<&Rules> {
        self.rules
            .iter()
            .find(|r| r.group.as_deref() == Some(group))
            .map(|r| &r.rules)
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

    /// Whether the rules tagged with a group are the ones Klavo would
    /// generate, apart from the encryption selectors a team may set, and come
    /// before every other rule.
    pub fn generated_up_to_date(&self) -> bool {
        let tagged = self.rules.iter().take_while(|r| r.managed()).count();
        if self.rules[tagged..].iter().any(CreationRule::managed) {
            return false;
        }
        let expected = self.klavo.as_ref().map(generated_rules).unwrap_or_default();
        tagged == expected.len() && self.rules[..tagged].iter().zip(&expected).all(same_keys)
    }

    /// The groups whose tagged rules aren't what Klavo generates for them,
    /// the encryption selectors apart (teams may set those): a different
    /// path, recipient list or number of rules, or a tagged rule after an
    /// untagged one. Then the names of tagged rules for groups that don't
    /// exist. Plain `sops` would encrypt new files differently.
    pub fn hand_edited_groups(&self) -> Vec<String> {
        let Some(klavo) = &self.klavo else {
            return Vec::new();
        };
        let expected = generated_rules(klavo);
        let first_untagged = self.rules.iter().position(|r| !r.managed());
        let mut out = Vec::new();
        for g in &klavo.groups {
            let name = Some(g.name.as_str());
            let want = expected.iter().filter(|r| r.group.as_deref() == name);
            let have = || {
                self.rules
                    .iter()
                    .enumerate()
                    .filter(move |(_, r)| r.group.as_deref() == name)
            };
            let late = have().any(|(i, _)| first_untagged.is_some_and(|u| i > u));
            let same = have().count() == want.clone().count()
                && have().map(|(_, r)| r).zip(want).all(same_keys);
            if late || !same {
                out.push(g.name.clone());
            }
        }
        for r in &self.rules {
            if let Some(g) = &r.group
                && !klavo.groups.iter().any(|k| &k.name == g)
                && !out.contains(g)
            {
                out.push(g.clone());
            }
        }
        // The personal rules, all together.
        let want = expected.iter().filter(|r| r.owner.is_some());
        let have = || {
            self.rules
                .iter()
                .enumerate()
                .filter(|(_, r)| r.owner.is_some())
        };
        let late = have().any(|(i, _)| first_untagged.is_some_and(|u| i > u));
        let same = have().count() == want.clone().count()
            && have().map(|(_, r)| r).zip(want).all(same_keys);
        if late || !same {
            out.push(PERSONAL_FOLDERS.to_string());
        }
        out
    }
}

/// How the personal rules are named where groups are named.
pub const PERSONAL_FOLDERS: &str = "the personal folders";

/// Whether two rules have the same path, recipients and group: everything
/// but the encryption selectors.
fn same_keys((a, b): (&CreationRule, &CreationRule)) -> bool {
    a.path_regex == b.path_regex
        && a.age == b.age
        && a.other_keys == b.other_keys
        && a.group == b.group
        && a.owner == b.owner
}

fn check(reason: impl Into<String>) -> Error {
    Error::EditCheck {
        reason: reason.into(),
    }
}

/// The `creation_rules` entries Klavo doesn't manage: every rule without a
/// `klavo_group`, and the comments between rules, in order.
fn unmanaged_entries(tree: &Node) -> Vec<&Entry> {
    match get(tree, "creation_rules") {
        Some(Node::List(es)) => es
            .iter()
            .filter(|e| {
                !matches!(e, Entry::Item(rule)
                    if get(rule, "klavo_group").is_some() || get(rule, "klavo_personal").is_some())
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Top-level entries other than Klavo's, as values.
fn others(tree: &Node) -> Vec<(&str, &Node)> {
    pairs(tree)
        .map(|ps| {
            ps.filter(|(k, _)| *k != "klavo" && *k != "creation_rules")
                .collect()
        })
        .unwrap_or_default()
}

impl SopsYaml {
    /// A new `.sops.yaml` holding only Klavo's section and its rules.
    pub fn new_file(klavo: &Klavo) -> Result<String, Error> {
        SopsYaml::parse("")?.with_klavo(klavo)
    }

    fn is_blank(&self) -> bool {
        matches!(&self.tree, Node::Map(es) if es.is_empty())
    }

    /// This file with `klavo` as its Klavo section and the generated rules
    /// to match, changing no other line. The result is parsed again and
    /// checked before it's returned.
    pub fn with_klavo(&self, klavo: &Klavo) -> Result<String, Error> {
        self.with_klavo_rules(klavo, &[])
    }

    /// [`SopsYaml::with_klavo`], where the groups in `set` get new
    /// encryption selectors in all their generated rules.
    pub fn with_klavo_rules(&self, klavo: &Klavo, set: &[GroupRules]) -> Result<String, Error> {
        klavo.validate()?;
        let klavo = &Klavo {
            version: klavo.needed_version(),
            ..klavo.clone()
        };
        for s in set {
            s.selectors
                .validate()
                .map_err(|e| check(format!("the rules for {} aren't valid ({e})", s.group)))?;
        }
        let generated = generated_keeping(klavo, self.klavo.as_ref(), &self.rules, set);
        let out = if self.is_blank() {
            let mut lines = klavo_lines(klavo);
            lines.push(String::new());
            lines.push("creation_rules:".into());
            for r in &generated {
                lines.extend(rule_lines(r, 2));
            }
            let nl = if self.text.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            lines.join(nl) + nl
        } else {
            self.splice(klavo, &generated)?
        };
        let new =
            SopsYaml::parse(&out).map_err(|e| check(format!("the result doesn't parse ({e})")))?;
        if new.klavo() != Some(klavo) {
            return Err(check("the klavo section didn't come out as intended"));
        }
        if unmanaged_entries(&new.tree) != unmanaged_entries(&self.tree) {
            return Err(check("the rules Klavo doesn't manage would change"));
        }
        if others(&new.tree) != others(&self.tree) {
            return Err(check("other settings in the file would change"));
        }
        if !new.generated_up_to_date() || new.rules[..generated.len()] != generated[..] {
            return Err(check("the generated rules didn't come out as intended"));
        }
        Ok(out)
    }

    fn splice(&self, klavo: &Klavo, generated: &[CreationRule]) -> Result<String, Error> {
        // A byte order mark stays first; line numbers don't change without it.
        let (bom, text) = match self.text.strip_prefix('\u{feff}') {
            Some(rest) => ("\u{feff}", rest),
            None => ("", self.text.as_str()),
        };
        let split = split_lines(text);
        let lines: Vec<&str> = split.iter().map(|(l, _)| *l).collect();
        // New lines end the way the first line does; existing lines keep theirs.
        let nl = split
            .first()
            .map(|(_, e)| *e)
            .filter(|e| !e.is_empty())
            .unwrap_or("\n");
        let trailing = split.last().is_some_and(|(_, e)| !e.is_empty());
        let layout: Layout = layout(text, &lines)?;
        // (start, end, replacement), on original line numbers.
        let mut edits: Vec<(usize, usize, Vec<String>)> = Vec::new();

        match layout.top.iter().find(|(k, _)| k == "klavo") {
            Some((_, line)) => {
                let start = if *line > 0 && lines[line - 1] == HEADER {
                    line - 1
                } else {
                    *line
                };
                let end = entry_end(&layout, &lines, *line);
                edits.push((start, end, klavo_lines(klavo)));
            }
            None => {
                // After any directives and the `---` that starts the document.
                let at = layout.doc_start.map_or(0, |l| l + 1);
                let mut block = klavo_lines(klavo);
                block.push(String::new());
                edits.push((at, at, block));
            }
        }

        let rules_line = layout
            .top
            .iter()
            .find(|(k, _)| k == "creation_rules")
            .map(|(_, l)| *l);
        match (&layout.rules, rules_line) {
            (RulesValue::Flow { empty: false }, _) => return Err(Error::FlowRules),
            (RulesValue::Missing, _) | (_, None) => {
                let mut block = Vec::new();
                if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                    block.push(String::new());
                }
                block.push("creation_rules:".into());
                for r in generated {
                    block.extend(rule_lines(r, 2));
                }
                edits.push((lines.len(), lines.len(), block));
            }
            (RulesValue::Null | RulesValue::Flow { .. }, Some(key)) => {
                let mut block = vec!["creation_rules:".to_string()];
                for r in generated {
                    block.extend(rule_lines(r, 2));
                }
                edits.push((key, key + 1, block));
            }
            (RulesValue::Block { items }, Some(key)) => {
                if items.len() != self.rules.len() {
                    return Err(check("creation_rules couldn't be matched line by line"));
                }
                let end = entry_end(&layout, &lines, key);
                let starts: Vec<usize> = items
                    .iter()
                    .map(|d| item_start(&lines, *d, key + 1))
                    .collect();
                // A rule Klavo generated runs from its `-` to its last line
                // that isn't blank or a comment: comments around it are the
                // user's, and stay.
                let next = |i: usize| starts.get(i + 1).copied().unwrap_or(end);
                let content_end = |i: usize| {
                    let mut e = next(i);
                    while e > items[i] + 1 && blank_or_comment(lines[e - 1]) {
                        e -= 1;
                    }
                    e
                };
                let column = items
                    .first()
                    .map_or(2, |d| lines[*d].len() - lines[*d].trim_start().len());
                // Generated rules go first: where the first rule's `-` is if
                // Klavo made it, else above the first rule and its comments.
                let at = match self.rules.first() {
                    None => key + 1,
                    Some(r) if r.managed() => items[0],
                    Some(_) => starts[0],
                };
                for (i, r) in self.rules.iter().enumerate() {
                    if r.managed() {
                        edits.push((items[i], content_end(i), Vec::new()));
                    }
                }
                let mut block = Vec::new();
                for r in generated {
                    block.extend(rule_lines(r, column));
                }
                edits.push((at, at, block));
            }
        }

        // Apply from the bottom up; at the same line, removals before insertions,
        // and Klavo's own section (pushed first) ends up on top.
        let mut out: Vec<(String, String)> = split
            .iter()
            .map(|(l, e)| (l.to_string(), e.to_string()))
            .collect();
        let mut order: Vec<usize> = (0..edits.len()).collect();
        order.sort_by(|a, b| {
            let (ea, eb) = (&edits[*a], &edits[*b]);
            eb.0.cmp(&ea.0).then(eb.1.cmp(&ea.1)).then(b.cmp(a))
        });
        for i in order {
            let (start, end, ref repl) = edits[i];
            out.splice(start..end, repl.iter().map(|l| (l.clone(), nl.to_string())));
        }
        let last = out.len().saturating_sub(1);
        let mut text = bom.to_string();
        for (i, (line, ending)) in out.iter().enumerate() {
            text.push_str(line);
            text.push_str(match (i == last, trailing) {
                (true, false) => "",
                _ if ending.is_empty() => nl,
                _ => ending,
            });
        }
        Ok(text)
    }
}
