//! Errors. None of them carries a secret value or a private key.

/// Everything that can go wrong in Klavo's library.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// Talking to an SSH agent failed.
    #[error(
        "can't talk to the SSH agent at {location}: {source}. Check that your password manager is open and its SSH agent is on, then run the command again"
    )]
    AgentIo {
        location: String,
        #[source]
        source: std::io::Error,
    },
    /// The SSH agent answered something that isn't valid.
    #[error(
        "the SSH agent at {location} sent an answer Klavo can't read: {reason}. Restart your password manager or its SSH agent, then run the command again"
    )]
    AgentProtocol { location: String, reason: String },
    /// The SSH agent declined to sign (often: the approval prompt was cancelled).
    #[error(
        "the SSH agent at {location} didn't sign: the approval was declined or the key isn't available. Unlock your password manager and approve the request, then run the command again"
    )]
    SignRefused { location: String },
    /// Only Ed25519 SSH keys can hold an age key.
    #[error(
        "the SSH key {fingerprint} isn't an Ed25519 key, and Klavo needs one: create an Ed25519 key in your password manager, or pick another with --key <fingerprint> (`klavo key list` shows your keys)"
    )]
    NotEd25519 { fingerprint: String },
    /// The agent's signature isn't an Ed25519 signature.
    #[error(
        "the SSH agent at {location} returned a signature that isn't a valid Ed25519 signature: check that it is your password manager's agent, then run the command again"
    )]
    BadSignature { location: String },
    /// Two signatures of the same message differ.
    #[error(
        "the SSH agent signs differently each time with {fingerprint}, so it can't hold a stable age key: use another Ed25519 key, picked with --key <fingerprint> (`klavo key list` shows your keys)"
    )]
    NotDeterministic { fingerprint: String },
    /// Keys of more than one listed person are in the agents.
    #[error("your SSH agents hold keys of several people listed in .sops.yaml ({}); Klavo won't guess which one is you: run the command again with --key <fingerprint> (`klavo key list` shows whose each key is)", names.join(", "))]
    KeysOfSeveralPeople { names: Vec<String> },
    /// The requested key isn't in any agent.
    #[error(
        "no SSH agent holds the key {fingerprint}: run `klavo key list` to see the keys your agents hold"
    )]
    KeyNotFound { fingerprint: String },
    /// The derived key isn't the one listed for this person.
    #[error(
        "the age key your SSH key gives isn't the one .sops.yaml lists for {name}, so .sops.yaml was changed by hand: run `klavo onboard` to list the right key"
    )]
    KeyMismatch { name: String },
    /// A valid entry's salt gives another age key than the one it lists:
    /// its proof was made by something other than Klavo.
    #[error(
        "the age key your SSH key gives with the salt in {name}'s entry isn't the age key it lists, though the entry's proof is valid, so something other than Klavo made that proof: run `klavo onboard --new-key` to list a new salt and age key"
    )]
    ProvenKeyMismatch { name: String },
    /// `onboard` would ask before going on, and can't here: what `--yes`
    /// would agree to. `reencrypt`: files in Klavo's groups your current
    /// age key reads; `alone`: groups with files where you're the only
    /// person, when Klavo can't derive your current age key; `outside`:
    /// files outside Klavo's groups that list your current age key.
    #[error("{}", onboard_needs_yes_text(.name, *.reencrypt, .alone, .outside))]
    OnboardNeedsYes {
        name: String,
        reencrypt: usize,
        alone: Vec<String>,
        outside: Vec<String>,
    },
    /// Files an earlier `sync` re-encrypted and didn't commit.
    #[error(
        "an earlier `klavo sync` re-encrypted these files and didn't commit them: {}. Commit them (`git commit`) or discard them (`git restore`), then run the command again",
        files.join(", ")
    )]
    SyncLeftovers { files: Vec<String> },
    /// Your age key would change, and these files, which only the age key
    /// listed now reads, couldn't be re-encrypted for the new one.
    #[error("{}", would_strand_text(.files))]
    WouldStrand { files: Vec<(String, String)> },
    /// `onboard` stopped before writing everything. `left`: files written
    /// for the new key that couldn't be put back.
    #[error("{}", onboard_stopped_text(.failed, .reason, .left))]
    OnboardStopped {
        failed: String,
        reason: String,
        left: Vec<String>,
    },
    /// A listed person's entry has no salt, so their age key can't be
    /// derived.
    #[error(
        "{name}'s entry in .sops.yaml has no salt, so their age key can't be derived: {name} runs `klavo onboard` on this branch, which lists a new age key for them"
    )]
    NoSalt { name: String },
    /// Your SSH key isn't listed, so there is no salt to derive your age key
    /// with.
    #[error(
        "your age key here depends on the salt in your entry, and this .sops.yaml doesn't list your SSH key: run `klavo onboard`, or `klavo whoami` for a teammate to add you"
    )]
    NotListedHere,
    /// A line that should be an age secret key isn't one.
    #[error(
        "{origin}, line {line}: not an age secret key (AGE-SECRET-KEY-1…): fix or remove that line, then run the command again"
    )]
    BadAgeKey { origin: String, line: usize },
    /// An age key file can't be read.
    #[error(
        "can't read the age key file {path}: {source}. Check that you may read it, or point SOPS_AGE_KEY_FILE at another file, then run the command again"
    )]
    KeyFile {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// A group path isn't a glob Klavo supports.
    #[error(
        "the path pattern `{glob}` can't be used: {reason}. Fix the pattern, then run the command again"
    )]
    BadGlob { glob: String, reason: String },
    /// A personal pattern that could claim the same file as another
    /// pattern.
    #[error(
        "the personal pattern `{pattern}` overlaps {with}, whatever name `{{name}}` stands for: change it with `klavo personal <pattern>`, or the group's with `klavo group edit`, then run the command again"
    )]
    PersonalOverlap { pattern: String, with: String },
    /// A path in a personal folder for a name nobody has.
    #[error(
        "`{path}` would be in {name}'s personal folder, but nobody named {name} is in .sops.yaml: check the name (`klavo status` lists everyone), or add them first with `klavo onboard`, `klavo add` or `klavo machine add`"
    )]
    NoSuchOwner { path: String, name: String },
    /// Turning personal folders off while some hold files.
    #[error(
        "personal folders still hold files ({}): move or delete these files first, then run the command again",
        files.join(", ")
    )]
    PersonalHasFiles { files: Vec<String> },
    /// A personal file that isn't encrypted for its owner alone.
    #[error(
        "`{path}` is in {owner}'s personal folder but isn't encrypted for {owner} alone yet: someone who can read it needs to run `klavo sync` first"
    )]
    NotInSyncPersonal { path: String, owner: String },
    /// `--no-kubernetes` on a group whose rules aren't the Kubernetes ones.
    #[error(
        "the group {group} doesn't encrypt only `data` and `stringData`, so there is nothing for --no-kubernetes to undo: check its rules with `klavo status`"
    )]
    NotKubernetes { group: String },
    /// `--kubernetes` on a group whose rules already are the Kubernetes ones.
    #[error(
        "the group {group} already encrypts only `data` and `stringData`, so nothing changes: run `klavo sync` if its files still need re-encrypting"
    )]
    AlreadyKubernetes { group: String },
    /// The `klavo:` section is from a newer Klavo.
    #[error(
        "the klavo section of .sops.yaml is version {found}; this Klavo understands versions 1 and 2, so update Klavo"
    )]
    UnsupportedVersion { found: u32 },
    /// A name with characters Klavo doesn't allow.
    #[error(
        "`{name}` can't be used as a name: use lowercase letters, digits, `-` and `_`, starting with a letter, at most 32 characters (and not `null`, `true` or `false`), then run the command again"
    )]
    BadName { name: String },
    /// The name is taken.
    #[error(
        "the name `{name}` is already used: pick another name (`klavo status` lists the names in use)"
    )]
    DuplicateName { name: String },
    /// The key is already listed for someone else.
    #[error(
        "{name}'s key is already listed for {other}, and a key can belong to only one person or machine: if they are the same, use the name {other} (`klavo status` lists everyone)"
    )]
    DuplicateKey { name: String, other: String },
    /// A key that isn't valid.
    #[error(
        "{name}: {reason}. Fix the key on the command line or in .sops.yaml, then run the command again"
    )]
    BadKey { name: String, reason: String },
    /// No person or machine by that name.
    #[error("no person or machine named `{name}`{}", suggestion(.did_you_mean, "everyone"))]
    UnknownMember {
        name: String,
        did_you_mean: Option<String>,
    },
    /// No group by that name.
    #[error("no group named `{name}`{}", suggestion(.did_you_mean, "the groups"))]
    UnknownGroup {
        name: String,
        did_you_mean: Option<String>,
    },
    #[error("{name} is already in {group}: `klavo status` shows each group's members")]
    AlreadyMember { name: String, group: String },
    #[error("{name} isn't in {group}: `klavo status` shows each group's members")]
    NotMember { name: String, group: String },
    /// Removing them would leave a group nobody can decrypt.
    #[error("{name} is the last member of {group}; add someone else to {group} first")]
    LastMember { name: String, group: String },
    #[error(
        "the group {group} has no members: list at least one under its `members:` in .sops.yaml, or remove the group there"
    )]
    EmptyGroup { group: String },
    #[error(
        "the group {group} has no paths: add at least one under its `paths:` in .sops.yaml, or remove the group there"
    )]
    NoPaths { group: String },
    /// A file would belong to two groups.
    #[error("the groups {a} and {b} overlap{}: give them patterns that don't overlap (`klavo group edit <group> <patterns>` changes a group's), then run the command again", file.as_ref().map(|f| format!(": `{f}` matches both")).unwrap_or_else(|| ": a file could match both".into()))]
    GroupsOverlap {
        a: String,
        b: String,
        file: Option<String>,
    },
    /// A file with non-age keys would fall into a group Klavo manages.
    #[error(
        "`{file}` {why}, so Klavo can't manage it in the group {group}: move it out of {group}'s paths or narrow the paths, then run the command again"
    )]
    NonAgeInGroup {
        group: String,
        file: String,
        why: &'static str,
    },
    /// A personal folder holds a file encrypted for non-age keys.
    #[error(
        "`{file}` {why}, so Klavo can't manage it in a personal folder: move it out, or set other patterns with `klavo personal <pattern>`, then run the command again"
    )]
    NonAgePersonal { file: String, why: &'static str },
    /// Removing a group would leave its files with their old recipients.
    #[error(
        "the group {group} still has files ({}): move or delete these files first, or give another group their paths, then run the command again",
        files.join(", ")
    )]
    GroupHasFiles { group: String, files: Vec<String> },
    /// `.sops.yaml` isn't something Klavo can read.
    #[error(".sops.yaml{}: {reason}. Fix .sops.yaml, then run the command again", line.map(|l| format!(", line {l}")).unwrap_or_default())]
    SopsYaml { line: Option<usize>, reason: String },
    /// A creation rule's `path_regex` doesn't compile.
    #[error(".sops.yaml: creation rule {} has a path_regex that isn't a valid regex: {reason}. Fix it in .sops.yaml, then run the command again", index + 1)]
    BadRegex { index: usize, reason: String },
    /// The rewritten `.sops.yaml` didn't come out as intended; nothing was written.
    #[error(
        "Klavo stopped before changing .sops.yaml: {reason}. Nothing was written. This is a bug in Klavo: please report it, and make the change in .sops.yaml by hand meanwhile"
    )]
    EditCheck { reason: String },
    /// `creation_rules` is written as a flow list (`[ … ]`).
    #[error(
        ".sops.yaml writes creation_rules as `[ … ]`; rewrite it as a list with one `- ` item per line so Klavo can add its rules"
    )]
    FlowRules,
    /// Files Klavo is about to change have uncommitted changes.
    #[error("commit or stash your changes to {}, then run the command again", files.join(", "))]
    Dirty { files: Vec<String> },
    /// Running git failed.
    #[error("git couldn't {action}: {reason}. Fix what git reports, then run the command again")]
    Git { action: String, reason: String },
    /// There is no `.sops.yaml` to work with.
    #[error(
        "Klavo found no .sops.yaml in this directory or the directories above it (in a git repository, up to its root): run Klavo in the directory that holds .sops.yaml (or below it), or, if there is none yet, run `klavo init` to start one"
    )]
    NoSopsYaml,
    /// `.sops.yaml` has no `klavo:` section.
    #[error("this `.sops.yaml` isn't set up for Klavo yet: run `klavo init`")]
    NoKlavoSection,
    /// Klavo can't ask here, so the answer must come as a flag.
    #[error("Klavo can't ask you this here (no terminal): run the command again with {flag}")]
    NeedsFlag { flag: String },
    /// A value to store, with no terminal to type it in.
    #[error(
        "Klavo can't ask for the value here (no terminal): pipe it in, as in `printf %s \"$VALUE\" | klavo set <file> <name>`"
    )]
    NeedsValue,
    /// The person cancelled a question (Ctrl-C).
    #[error("cancelled: nothing was changed; run the command again when you're ready")]
    Cancelled,
    /// A second, different SSH key was asked to unlock in the same run.
    #[error(
        "Klavo already unlocked with another SSH key in this run; run the command again with only one key"
    )]
    DifferentKey,
    /// Nothing can unlock the secrets.
    #[error("Klavo found no key: open your password manager and enable its SSH agent, or set KLAVO_AGE_KEY{}", unreachable_note(.unreachable))]
    NoKey { unreachable: Vec<String> },
    /// The command needs an SSH key, but `KLAVO_AGE_KEY` turns agents off.
    #[error(
        "KLAVO_AGE_KEY is set, so Klavo uses only that key and asks no SSH agent, but this command needs your SSH key: run the command again without KLAVO_AGE_KEY"
    )]
    MachineKeyOnly,
    /// `init` on a repository that already uses Klavo.
    #[error("this repository already uses Klavo: run `klavo onboard` to add yourself")]
    AlreadyInitialized,
    /// The command would change nothing.
    #[error("{what}")]
    NothingToDo { what: String },
    /// Your user name can't be used as a Klavo name.
    #[error(
        "Klavo can't turn your user name into a name: run the command again with --name <name> (lowercase letters, digits, `-` and `_`, starting with a letter)"
    )]
    NoName,
    /// A line that isn't what `klavo whoami` prints.
    #[error(
        "that isn't a line `klavo whoami` prints ({reason}): ask them to run `klavo whoami` and send you the whole line"
    )]
    BadWhoami { reason: String },
    /// People whose entry in `.sops.yaml` has no salt, or no valid proof
    /// that their SSH key vouches for their age key and salt.
    #[error("{}", unproven_text(.names))]
    Unproven { names: Vec<String> },
    /// `sync` stopped before re-encrypting every file. The files it wrote
    /// are valid SOPS files; nothing was committed.
    #[error(
        "sync stopped at {failed}: {reason}. {}Nothing was committed: fix the problem, then run `klavo sync` again",
        written_note(.written)
    )]
    SyncFailed {
        written: Vec<String>,
        failed: String,
        reason: String,
    },
    /// The files or `.sops.yaml` changed between `sync`'s plan and its
    /// confirmation; nothing was written.
    #[error(
        "the secret files or .sops.yaml changed since you confirmed what sync would do; nothing was written: run `klavo sync` again to see the new plan"
    )]
    PlanChanged,
    /// Klavo changed files but couldn't commit them. `reason` is git's
    /// failure, already cleaned; `branch` is the branch Klavo is on now,
    /// `previous` the one it started on.
    #[error("{}", not_committed(.reason, .branch, .previous, .files))]
    NotCommitted {
        reason: String,
        branch: Option<String>,
        previous: Option<String>,
        files: Vec<String>,
    },
    /// `set` and `edit` only touch files that match their group exactly.
    #[error(
        "`{path}` isn't encrypted for exactly the members of {group} yet: someone in {group} needs to run `klavo sync` first"
    )]
    NotInSync { path: String, group: String },
    /// A file in a group's paths that isn't encrypted.
    #[error(
        "`{path}` is in a group's paths but isn't encrypted, so if it was ever committed its values are in git history and should be changed (rotated): remove the file, then recreate the values with `klavo set {path} <KEY>`, which encrypts the new file for its group"
    )]
    PlaintextInGroup { path: String },
    /// The file isn't in a group Klavo manages.
    #[error(
        "`{path}` isn't in one of Klavo's groups, so Klavo won't change it: Klavo only changes files in its groups (`klavo status` lists them); use sops for other files"
    )]
    NotKlavos { path: String },
    /// The path's name makes it a binary file, which `sops` stores whole,
    /// so Klavo has no values to change in it.
    #[error(
        "`{path}` isn't a format Klavo can edit: use a name ending in .yaml, .yml, .json or .env, or .ini for `klavo edit`"
    )]
    UnsupportedFormat { path: String },
    /// The text typed in the editor can't be stored. `reason` holds no content.
    #[error(
        "the edited text can't be saved: {reason}. Nothing was saved: run `klavo edit` again to fix it"
    )]
    EditedFileInvalid { reason: String },
    /// A file Klavo can't open or change, with a fixed reason (never content).
    #[error("can't use `{path}`: {reason}")]
    CantUse { path: String, reason: String },
    /// What `sops` encrypted isn't for exactly the recipients and rules
    /// Klavo asked for; nothing was written. `reason` is fixed text.
    #[error(
        "Klavo stopped before writing `{path}`: what sops encrypted {reason}. Nothing was written. This is a bug in Klavo: please report it at https://github.com/rustware/klavo/issues, and change the file with sops itself meanwhile"
    )]
    SopsOutput { path: String, reason: String },
    /// With the group's new rules, `sops` left a value or comment in plain
    /// text that the file encrypts now; nothing was written. `what` names
    /// it, never its content.
    #[error(
        "Klavo stopped before writing `{path}`: with its group's encryption rules, sops would store {what} in plain text, though it is encrypted now. Nothing was written. sops reads some regexes differently from Klavo (`\\w`, `\\d`, `\\s` and `\\b` match only ASCII in sops): check the group's rule in .sops.yaml, then run the command again"
    )]
    WouldExpose { path: String, what: String },
    /// The group's rules leave every value of an edited file in plain text;
    /// nothing was written.
    #[error(
        "`{path}` wasn't saved: {group}'s encryption rules in .sops.yaml would store every value in it in plain text. Nothing was written: check that rule in .sops.yaml, then run `klavo edit {path}` again"
    )]
    RulesEncryptNothing { path: String, group: String },
    /// A path that is a symbolic link or goes through one: Klavo never
    /// reads or writes through a link.
    #[error(
        "`{path}` is a symbolic link, or inside a linked directory, and Klavo doesn't follow links: put the file itself there, or move it out of the repository"
    )]
    Linked { path: String },
    /// `run` found a variable that would change how programs start.
    #[error(
        "`{file}` sets `{name}`, which `klavo run` won't pass on because it changes how programs start or where they connect: rename it in the file with `klavo edit {file}`, or set it in your shell instead"
    )]
    DeniedName { file: String, name: String },
    /// Two files of your groups set the same variable.
    #[error(
        "`{name}` is set in both `{}` and `{}`: remove it from one of them with `klavo edit`, or pick one group with `-g`",
        files.0, files.1
    )]
    NameConflict {
        name: String,
        files: (String, String),
    },
    /// A value that can't be an environment variable's value.
    #[error(
        "the value of `{name}` in `{file}` contains a NUL character, which an environment variable can't hold: fix it with `klavo edit {file}`"
    )]
    BadEnvValue { file: String, name: String },
    /// `-g` named a group you can't decrypt.
    #[error(
        "you aren't a member of {group}, so `klavo run` can't read its secrets: ask a member of {group} to run `klavo grant <you> {group}`"
    )]
    NotAMemberOf { group: String },
    /// A file you can't decrypt yet.
    #[error(
        "{you} can't decrypt `{path}` yet: they were added to *{group}* but the file hasn't been re-encrypted. Someone in *{group}* needs to run `klavo sync`."
    )]
    NeedsSyncForRun {
        path: String,
        group: String,
        you: String,
    },
    /// `set` would have to read a value from a terminal it can't hide it on.
    #[error(
        "Klavo won't read the value from your terminal here, because it can't hide what you type (standard error isn't a terminal): pipe the value in, as in `printf %s \"$VALUE\" | klavo set <file> <name>`, or run the command in a terminal"
    )]
    ValueNeedsPipe,
    /// The editor for `edit` couldn't be run, or failed. Nothing was saved.
    #[error(
        "the editor `{cmd}` {reason}, so nothing was saved: set VISUAL or EDITOR to an editor that waits until you close the file, then run `klavo edit` again"
    )]
    Editor { cmd: String, reason: String },
    /// The command given to `run` can't be started.
    #[error(
        "can't start `{cmd}`: it wasn't found or can't be run; check the command, then run `klavo run -- <command>` again"
    )]
    CommandNotFound { cmd: String },
    /// The pinned `sops` couldn't be downloaded. `from` is where Klavo
    /// tried, `url` the official release file.
    #[error(
        "Klavo needs sops {version} and couldn't get it from {from}: {cause}. Download {url} yourself, put it in a folder, and run the command again with KLAVO_SOPS_MIRROR=<that folder's full path>: Klavo checks its SHA-256 ({sha256}) and installs it. Or set KLAVO_SOPS to the path of your own sops 3.13.2 or newer."
    )]
    SopsDownload {
        version: String,
        from: String,
        url: String,
        sha256: String,
        cause: String,
    },
    /// What was downloaded isn't the pinned release. `url` is where it came
    /// from.
    #[error(
        "the sops download from {url} isn't the official release (SHA-256 {actual}, expected {expected}). Nothing was installed. If you set KLAVO_SOPS_MIRROR, check that mirror; otherwise try again later."
    )]
    SopsChecksum {
        url: String,
        expected: String,
        actual: String,
    },
    /// The installed `sops` is no longer the pinned release.
    #[error(
        "the sops at {path} isn't the release Klavo installed (SHA-256 {actual}, expected {expected}), so Klavo won't run it: remove it, and the next command downloads it again. If anyone else can write to that folder, set KLAVO_HOME to a folder only you can write to"
    )]
    SopsChanged {
        path: String,
        expected: String,
        actual: String,
    },
    /// `KLAVO_SOPS` doesn't name a usable `sops`.
    #[error(
        "KLAVO_SOPS points at {path}, which can't be used: {problem}. Set KLAVO_SOPS to a sops 3.13.2 or newer, or unset it so Klavo installs its own."
    )]
    SopsOverride { path: String, problem: String },
    /// There is no pinned `sops` for this computer.
    #[error(
        "Klavo has no sops download for {os} on {arch}: install sops 3.13.2 or newer yourself, then set KLAVO_SOPS to its path."
    )]
    SopsUnsupportedPlatform { os: String, arch: String },
    /// Reading or writing a file failed.
    #[error(
        "can't access {path}: {source}. Check that it exists and that you may read and write it, then run the command again"
    )]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// A "did you mean", and where to see every name.
fn suggestion(s: &Option<String>, what: &str) -> String {
    match s {
        Some(s) => format!("; did you mean \"{s}\"? Run `klavo status` to see {what}"),
        None => format!(": run `klavo status` to see {what}"),
    }
}

fn unreachable_note(agents: &[String]) -> String {
    if agents.is_empty() {
        String::new()
    } else {
        format!(
            ". These agents exist but couldn't be reached: {}",
            agents.join("; ")
        )
    }
}

fn unproven_text(names: &[String]) -> String {
    let (whose, has, who) = match names {
        [one] => (format!("{one}'s entry"), "has", one.clone()),
        many => (
            format!("the entries of {}", many.join(", ")),
            "have",
            "each of them".to_string(),
        ),
    };
    format!(
        "{whose} in .sops.yaml {has} no salt, or no valid proof that the SSH key vouches for the age key and salt, so Klavo won't encrypt until that is fixed: ask {who} to run `klavo onboard` on this branch, which lists a new age key for them, then run your command again"
    )
}

fn onboard_needs_yes_text(
    name: &str,
    reencrypt: usize,
    alone: &[String],
    outside: &[String],
) -> String {
    let files = |n: usize| {
        if n == 1 {
            "1 file".to_string()
        } else {
            format!("{n} files")
        }
    };
    let mut out = format!(
        "Klavo can't ask you this here (no terminal). `klavo onboard` would list a new age key for {name}"
    );
    if reencrypt > 0 {
        out.push_str(&format!(
            " and re-encrypt {} your current age key reads for it",
            files(reencrypt)
        ));
    }
    out.push('.');
    if !alone.is_empty() {
        out.push_str(&format!(
            "\nKlavo can't derive the age key your entry lists now, and you're the only person in {}: the files there would become unreadable to everyone.",
            alone.join(", ")
        ));
    }
    if !outside.is_empty() {
        out.push_str(&format!(
            "\n{} outside Klavo's groups {} your current age key and wouldn't be re-encrypted, so {} be left unreadable: {}.",
            files(outside.len()),
            if outside.len() == 1 { "lists" } else { "list" },
            if outside.len() == 1 { "it would" } else { "they would" },
            outside.join(", ")
        ));
    }
    out.push_str(
        "\nRun it in a terminal to see the plan and answer, or again with --yes to go ahead.",
    );
    out
}

fn would_strand_text(files: &[(String, String)]) -> String {
    let list: Vec<String> = files
        .iter()
        .map(|(path, why)| format!("{path} ({why})"))
        .collect();
    format!(
        "your age key would change, but Klavo can't re-encrypt these files for the new one, and only the age key your entry lists now reads them: {}. Nothing was changed: fix them, then run `klavo onboard` again",
        list.join("; ")
    )
}

fn onboard_stopped_text(failed: &str, reason: &str, left: &[String]) -> String {
    if left.is_empty() {
        format!(
            "onboard stopped at {failed}: {reason}. Nothing was changed: fix the problem, then run `klavo onboard` again"
        )
    } else {
        format!(
            "onboard stopped at {failed}: {reason}. These files are re-encrypted for an age key .sops.yaml doesn't list, and Klavo couldn't put them back: {}. Restore them from git (`git checkout -- <file>`) or a backup, fix the problem, then run `klavo onboard` again",
            left.join(", ")
        )
    }
}

fn written_note(written: &[String]) -> String {
    if written.is_empty() {
        "No file was changed. ".into()
    } else {
        format!(
            "These files were re-encrypted (they are valid, but not committed): {}. ",
            written.join(", ")
        )
    }
}

fn not_committed(
    reason: &str,
    branch: &Option<String>,
    previous: &Option<String>,
    files: &[String],
) -> String {
    let list = files.join(", ");
    let paths = files.join(" ");
    let mut out = format!("{reason}. These files are changed but not committed: {list}. ");
    match (branch, previous) {
        (Some(b), Some(p)) if b != p => out.push_str(&format!(
            "Klavo is on the new branch `{b}`. To keep the change, run `git commit -- {paths}` and `git push -u origin {b}`; to undo it, run `git checkout {p}` and `git branch -D {b}` (the changed files stay in your working tree)"
        )),
        (Some(b), _) => out.push_str(&format!(
            "Klavo is on `{b}`. To keep the change, run `git commit -- {paths}` and `git push`"
        )),
        (None, _) => out.push_str(&format!(
            "To keep the change, check out a branch and run `git commit -- {paths}`"
        )),
    }
    out
}
