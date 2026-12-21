//! Every error Klavo can show ends with what to do next.

use klavo::Error;
use klavo::prompt::{NoPrompt, Prompt, Scripted};

fn s(text: &str) -> String {
    text.to_string()
}

fn io() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permission denied")
}

/// One of every variant, with the field values Klavo really uses where
/// the next step lives in a field.
fn every_error() -> Vec<Error> {
    vec![
        Error::AgentIo {
            location: s("/tmp/agent.sock"),
            source: io(),
        },
        Error::AgentProtocol {
            location: s("/tmp/agent.sock"),
            reason: s("unexpected message type 5"),
        },
        Error::SignRefused {
            location: s("/tmp/agent.sock"),
        },
        Error::NotEd25519 {
            fingerprint: s("SHA256:abc"),
        },
        Error::BadSignature {
            location: s("/tmp/agent.sock"),
        },
        Error::NotDeterministic {
            fingerprint: s("SHA256:abc"),
        },
        Error::KeysOfSeveralPeople {
            names: vec![s("ana"), s("ben")],
        },
        Error::KeyNotFound {
            fingerprint: s("SHA256:abc"),
        },
        Error::KeyMismatch { name: s("ana") },
        Error::ProvenKeyMismatch { name: s("ana") },
        Error::BadAgeKey {
            origin: s("KLAVO_AGE_KEY"),
            line: 1,
        },
        Error::KeyFile {
            path: s("keys.txt"),
            source: io(),
        },
        Error::BadGlob {
            glob: s("/secrets/**"),
            reason: s("it's empty"),
        },
        Error::PersonalOverlap {
            pattern: s("secrets/{name}/**"),
            with: s("the group staging"),
        },
        Error::NonAgePersonal {
            file: s("secrets/personal/ana/kms.yaml"),
            why: "is also encrypted for keys that aren't age keys (KMS, PGP)",
        },
        Error::NoSuchOwner {
            path: s("secrets/personal/zed/a.yaml"),
            name: s("zed"),
        },
        Error::PersonalHasFiles {
            files: vec![s("secrets/personal/ana/a.yaml")],
        },
        Error::NotInSyncPersonal {
            path: s("secrets/personal/ana/a.yaml"),
            owner: s("ana"),
        },
        Error::NotKubernetes { group: s("deploy") },
        Error::AlreadyKubernetes { group: s("deploy") },
        Error::UnsupportedVersion { found: 3 },
        Error::BadName { name: s("Ana") },
        Error::DuplicateName { name: s("ana") },
        Error::DuplicateKey {
            name: s("ben"),
            other: s("ana"),
        },
        Error::BadKey {
            name: s("ben"),
            reason: s("its age key isn't a valid age public key (age1…)"),
        },
        Error::UnknownMember {
            name: s("bne"),
            did_you_mean: Some(s("ben")),
        },
        Error::UnknownMember {
            name: s("zed"),
            did_you_mean: None,
        },
        Error::UnknownGroup {
            name: s("stagin"),
            did_you_mean: Some(s("staging")),
        },
        Error::UnknownGroup {
            name: s("zed"),
            did_you_mean: None,
        },
        Error::AlreadyMember {
            name: s("ben"),
            group: s("staging"),
        },
        Error::NotMember {
            name: s("ben"),
            group: s("staging"),
        },
        Error::LastMember {
            name: s("ben"),
            group: s("staging"),
        },
        Error::EmptyGroup {
            group: s("staging"),
        },
        Error::NoPaths {
            group: s("staging"),
        },
        Error::GroupsOverlap {
            a: s("staging"),
            b: s("prod"),
            file: Some(s("secrets/a.yaml")),
        },
        Error::GroupsOverlap {
            a: s("staging"),
            b: s("prod"),
            file: None,
        },
        Error::NonAgeInGroup {
            group: s("staging"),
            file: s("secrets/kms.yaml"),
            why: klavo::files::non_age_reason(false),
        },
        Error::NonAgeInGroup {
            group: s("staging"),
            file: s("secrets/app.ini"),
            why: klavo::files::non_age_reason(true),
        },
        Error::GroupHasFiles {
            group: s("staging"),
            files: vec![s("secrets/a.yaml")],
        },
        Error::SopsYaml {
            line: Some(3),
            reason: s("the top level must be a map"),
        },
        Error::BadRegex {
            index: 0,
            reason: s("unclosed group"),
        },
        Error::EditCheck {
            reason: s("the result doesn't parse"),
        },
        Error::FlowRules,
        Error::Dirty {
            files: vec![s(".sops.yaml")],
        },
        Error::Git {
            action: s("commit"),
            reason: s("hook declined"),
        },
        Error::NoSopsYaml,
        Error::NoKlavoSection,
        Error::NeedsFlag { flag: s("--yes") },
        Error::NeedsValue,
        Error::Cancelled,
        Error::DifferentKey,
        Error::NoKey {
            unreachable: vec![],
        },
        Error::MachineKeyOnly,
        Error::AlreadyInitialized,
        Error::NothingToDo {
            what: s(
                "ana is already listed with these keys: add `-g <group>` to join a group, or run `klavo status`",
            ),
        },
        Error::NoName,
        Error::BadWhoami {
            reason: s("it should have six parts"),
        },
        Error::Unproven {
            names: vec![s("ben")],
        },
        Error::NoSalt { name: s("ana") },
        Error::NotListedHere,
        Error::Unproven {
            names: vec![s("ben"), s("dan")],
        },
        Error::SyncFailed {
            written: vec![],
            failed: s("secrets/a.yaml"),
            reason: s("permission denied"),
        },
        Error::OnboardNeedsYes {
            name: s("ana"),
            reencrypt: 2,
            alone: vec![s("default")],
            outside: vec![s("other/b.yaml")],
        },
        Error::SyncLeftovers {
            files: vec![s("secrets/a.yaml")],
        },
        Error::WouldStrand {
            files: vec![(
                s("secrets/kms.yaml"),
                s(
                    "it is also encrypted for KMS or PGP keys, which Klavo doesn't manage: update its recipients with sops, or move it out of its group's paths",
                ),
            )],
        },
        Error::OnboardStopped {
            failed: s("secrets/a.yaml"),
            reason: s("can't write it: permission denied"),
            left: vec![],
        },
        Error::OnboardStopped {
            failed: s(".sops.yaml"),
            reason: s("can't write it: permission denied"),
            left: vec![s("secrets/a.yaml")],
        },
        Error::PlanChanged,
        Error::NotCommitted {
            reason: s("git couldn't commit: hook declined"),
            branch: Some(s("klavo/grant-ben-prod")),
            previous: Some(s("main")),
            files: vec![s(".sops.yaml")],
        },
        Error::NotInSync {
            path: s("secrets/a.yaml"),
            group: s("staging"),
        },
        Error::PlaintextInGroup {
            path: s("secrets/a.yaml"),
        },
        Error::NotKlavos {
            path: s("legacy/a.yaml"),
        },
        Error::UnsupportedFormat {
            path: s("secrets/a.txt"),
        },
        Error::EditedFileInvalid {
            reason: s("line 1 isn't valid dotenv"),
        },
        Error::CantUse {
            path: s("secrets/a.yaml"),
            reason: s("it changed while you were editing: run `klavo edit` again"),
        },
        Error::SopsOutput {
            path: s("secrets/a.yaml"),
            reason: s("is for other recipients than the group's members"),
        },
        Error::WouldExpose {
            path: s("secrets/a.yaml"),
            what: s("`password`"),
        },
        Error::RulesEncryptNothing {
            path: s("secrets/a.yaml"),
            group: s("staging"),
        },
        Error::Linked {
            path: s("secrets/staging/link.yaml"),
        },
        Error::DeniedName {
            file: s("secrets/a.env"),
            name: s("PATH"),
        },
        Error::NameConflict {
            name: s("X"),
            files: (s("a.env"), s("b.env")),
        },
        Error::BadEnvValue {
            file: s("a.yaml"),
            name: s("X"),
        },
        Error::NotAMemberOf { group: s("prod") },
        Error::NeedsSyncForRun {
            path: s("secrets/a.env"),
            group: s("staging"),
            you: s("ben"),
        },
        Error::ValueNeedsPipe,
        Error::Editor {
            cmd: s("vi"),
            reason: s("exited with an error"),
        },
        Error::CommandNotFound { cmd: s("npm") },
        Error::Io {
            path: s("secrets/a.yaml"),
            source: io(),
        },
        Error::SopsDownload {
            version: s("3.13.3"),
            from: s("https://example.com/v3.13.3/sops"),
            url: s("https://github.com/getsops/sops/releases/download/v3.13.3/sops"),
            sha256: s("abc123"),
            cause: s("connection refused"),
        },
        Error::SopsChecksum {
            url: s("https://example.com/v3.13.3/sops"),
            expected: s("abc123"),
            actual: s("def456"),
        },
        Error::SopsChanged {
            path: s("/home/me/.klavo/sops/3.13.2/sops"),
            expected: s("abc123"),
            actual: s("def456"),
        },
        Error::SopsOverride {
            path: s("/opt/sops"),
            problem: s("its version is 3.12.9"),
        },
        Error::SopsUnsupportedPlatform {
            os: s("freebsd"),
            arch: s("x86_64"),
        },
    ]
}

/// The phrases a next step starts with.
const NEXT_STEP: &[&str] = &[
    "run ",
    "`klavo ",
    "`git ",
    "approve ",
    "pipe ",
    "rename ",
    "restore ",
    "fix ",
    "move ",
    "pick ",
    "ask ",
    "update klavo",
    "set visual",
    "use lowercase",
    "commit or stash",
    "report ",
    "convert ",
    "check ",
    "open your password manager",
    "list at least",
    "add at least",
    "add someone",
    "create one",
    "use another",
    "give ",
    "remove ",
    "rewrite ",
    "use a name",
    "download ",
    "set klavo_sops",
    "install sops",
];

fn variant(e: &Error) -> String {
    let debug = format!("{e:?}");
    debug
        .split(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn every_error_says_what_to_do_next() {
    let missing: Vec<String> = every_error()
        .iter()
        .map(|e| e.to_string())
        .filter(|text| {
            let lower = text.to_lowercase();
            !NEXT_STEP.iter().any(|step| lower.contains(step))
        })
        .collect();
    assert!(missing.is_empty(), "no next step:\n{}", missing.join("\n"));
}

/// The list above covers every variant `error.rs` declares.
#[test]
fn every_variant_is_checked() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/error.rs")).unwrap();
    let body = src
        .split("pub enum Error {")
        .nth(1)
        .unwrap()
        .split("\n}\n")
        .next()
        .unwrap();
    let declared: Vec<&str> = body
        .lines()
        .filter_map(|l| l.strip_prefix("    "))
        .filter(|l| l.starts_with(|c: char| c.is_ascii_uppercase()))
        .map(|l| l.split(|c: char| !c.is_alphanumeric()).next().unwrap())
        .collect();
    let checked: Vec<String> = every_error().iter().map(variant).collect();
    let unchecked: Vec<&&str> = declared
        .iter()
        .filter(|d| !checked.iter().any(|c| c == **d))
        .collect();
    assert!(unchecked.is_empty(), "not in every_error(): {unchecked:?}");
}

/// Without a terminal, a value can only come from a pipe; there is no
/// `--value` flag.
#[test]
fn a_value_without_a_terminal_is_piped() {
    for err in [
        NoPrompt.secret("Value").unwrap_err(),
        Scripted {
            answers: Default::default(),
        }
        .secret("Value")
        .unwrap_err(),
    ] {
        let text = err.to_string();
        assert!(text.contains("pipe"), "{text}");
        assert!(text.contains("klavo set"), "{text}");
        assert!(!text.contains("--value"), "{text}");
    }
}

/// The cases the rule is easiest to get wrong.
#[test]
fn specific_next_steps() {
    let text = |e: Error| e.to_string();
    let several = text(Error::KeysOfSeveralPeople {
        names: vec![s("ana"), s("ben")],
    });
    assert!(several.contains("--key <fingerprint>"), "{several}");
    assert!(several.contains("`klavo key list`"), "{several}");
    let missing = text(Error::KeyNotFound {
        fingerprint: s("SHA256:abc"),
    });
    assert!(missing.contains("`klavo key list`"), "{missing}");
    let mismatch = text(Error::KeyMismatch { name: s("ana") });
    assert!(mismatch.contains("`klavo onboard`"), "{mismatch}");
    let refused = text(Error::SignRefused {
        location: s("/tmp/agent.sock"),
    });
    assert!(refused.contains("approve"), "{refused}");
    assert!(refused.contains("run the command again"), "{refused}");
    for e in [
        Error::NotMember {
            name: s("ben"),
            group: s("prod"),
        },
        Error::AlreadyMember {
            name: s("ben"),
            group: s("prod"),
        },
        Error::DuplicateName { name: s("ben") },
    ] {
        let t = text(e);
        assert!(t.contains("`klavo status`"), "{t}");
    }
    let overlap = text(Error::GroupsOverlap {
        a: s("staging"),
        b: s("prod"),
        file: None,
    });
    assert!(overlap.contains("`klavo group edit"), "{overlap}");
    let none = text(Error::NoSopsYaml);
    assert!(none.contains("directories above it"), "{none}");
    assert!(none.contains("`klavo init`"), "{none}");
}

/// What a person without a usable entry is told, word for word.
#[test]
fn salt_and_entry_texts() {
    assert_eq!(
        Error::NoSalt { name: s("ana") }.to_string(),
        "ana's entry in .sops.yaml has no salt, so their age key can't be derived: ana runs `klavo onboard` on this branch, which lists a new age key for them"
    );
    assert_eq!(
        Error::NotListedHere.to_string(),
        "your age key here depends on the salt in your entry, and this .sops.yaml doesn't list your SSH key: run `klavo onboard`, or `klavo whoami` for a teammate to add you"
    );
    assert_eq!(
        Error::Unproven {
            names: vec![s("ben")]
        }
        .to_string(),
        "ben's entry in .sops.yaml has no salt, or no valid proof that the SSH key vouches for the age key and salt, so Klavo won't encrypt until that is fixed: ask ben to run `klavo onboard` on this branch, which lists a new age key for them, then run your command again"
    );
    let many = Error::Unproven {
        names: vec![s("ben"), s("dan")],
    }
    .to_string();
    assert!(
        many.starts_with("the entries of ben, dan in .sops.yaml have no salt, or no valid proof"),
        "{many}"
    );
    assert!(
        many.contains("ask each of them to run `klavo onboard` on this branch, which lists a new age key for them"),
        "{many}"
    );
}
