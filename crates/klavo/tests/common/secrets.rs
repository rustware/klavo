//! Encrypted fixtures written with test identities.

use age::x25519::Identity;
use klavo::config::{Group, Klavo, Machine, Person, SopsYaml};
use klavo_sops::{Entry, Format, Node, PlainDoc, Rules, Scalar, SopsFile};

use super::fake_agent::seeded_key;

pub struct Team {
    pub ana: Identity,
    pub ci: Identity,
    pub stranger: Identity,
    pub klavo: Klavo,
}

impl Team {
    pub fn pub_of(id: &Identity) -> String {
        id.to_public().to_string()
    }
}

fn group(name: &str, paths: &[&str], members: &[&str]) -> Group {
    Group {
        name: name.into(),
        paths: paths.iter().map(|s| s.to_string()).collect(),
        members: members.iter().map(|s| s.to_string()).collect(),
    }
}

/// ana (person), ci (machine), and a stranger who is nobody; group
/// `staging` = `secrets/staging/**` for ana + ci.
pub fn team() -> Team {
    let ana = Identity::generate();
    let ci = Identity::generate();
    let stranger = Identity::generate();
    let ssh = klavo::agent::AgentKey {
        blob: seeded_key(1).public_key().to_bytes().unwrap(),
        comment: String::new(),
    }
    .public_line();
    let mut klavo = Klavo::new();
    klavo
        .add_person(Person {
            name: "ana".into(),
            ssh,
            age: Team::pub_of(&ana),
        })
        .unwrap();
    klavo
        .add_machine(Machine {
            name: "ci".into(),
            age: Team::pub_of(&ci),
        })
        .unwrap();
    klavo
        .add_group(group("staging", &["secrets/staging/**"], &["ana", "ci"]))
        .unwrap();
    Team {
        ana,
        ci,
        stranger,
        klavo,
    }
}

/// A `.sops.yaml` for `klavo`, followed by one unmanaged rule per regex.
pub fn sops_yaml(klavo: &Klavo, unmanaged_regexes: &[&str]) -> String {
    let mut text = SopsYaml::new_file(klavo).unwrap();
    for re in unmanaged_regexes {
        text.push_str(&format!("  - path_regex: {re}\n    age: {}\n", other_age()));
    }
    text
}

fn other_age() -> String {
    Team::pub_of(&Identity::generate())
}

/// `src` encrypted for `recipients` with `rules`.
pub fn encrypt(format: Format, src: &str, rules: &Rules, recipients: &[&Identity]) -> String {
    let keys: Vec<String> = recipients.iter().map(|i| Team::pub_of(i)).collect();
    encrypt_for_keys(format, src, rules, &keys)
}

/// Like [`encrypt`], for public keys only.
pub fn encrypt_for_keys(format: Format, src: &str, rules: &Rules, keys: &[String]) -> String {
    let doc = PlainDoc::parse(format, src).unwrap();
    SopsFile::encrypt(&doc, rules, keys, time::OffsetDateTime::UNIX_EPOCH)
        .unwrap()
        .to_string()
}

/// A YAML file encrypted with sops's default rules.
pub fn encrypt_yaml(src: &str, recipients: &[&Identity]) -> String {
    encrypt(Format::Yaml, src, &Rules::sops_default(), recipients)
}

/// A YAML file whose metadata also holds a KMS key.
pub fn encrypt_with_kms(src: &str, recipients: &[&Identity]) -> String {
    let keys: Vec<String> = recipients.iter().map(|i| Team::pub_of(i)).collect();
    let doc = PlainDoc::parse(Format::Yaml, src).unwrap();
    let mut file = SopsFile::encrypt(
        &doc,
        &Rules::sops_default(),
        &keys,
        time::OffsetDateTime::UNIX_EPOCH,
    )
    .unwrap();
    file.metadata.non_age.push("kms".into());
    file.metadata.extra.push((
        "kms".into(),
        Node::List(vec![Entry::Item(Node::Map(vec![Entry::Pair(
            "arn".into(),
            Node::Scalar(Scalar::Str(
                "arn:aws:kms:eu-west-1:111122223333:key/x".into(),
            )),
        )]))]),
    ));
    file.to_string()
}
