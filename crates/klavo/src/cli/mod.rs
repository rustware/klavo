//! The `klavo` command: arguments, one operation per command, and the text
//! and exit code of its result.

pub mod editor;
pub mod prompt;
pub mod render;
pub mod signals;
pub mod tui;

use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};

use clap::{Args, CommandFactory, Parser, Subcommand};
use zeroize::Zeroizing;

use crate::Error;
use crate::ops::{self, Ctx, SaveOutcome, Status};
use crate::prompt::{NoPrompt, Prompt};
use crate::sops::LazySops;
use crate::term::clean_line;
use crate::unlock::Unlock;
use crate::workspace::Workspace;

/// Team secrets in your repo, encrypted with SOPS and unlocked by your
/// password manager's SSH agent.
#[derive(Parser)]
#[command(name = "klavo", version, about)]
struct Cli {
    /// The SSH key to use, by fingerprint (SHA256:…), when your agents hold several
    #[arg(long, global = true, value_name = "FINGERPRINT")]
    key: Option<String>,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Args)]
pub(crate) struct NoCommit {
    /// Leave the changes in the working tree: no branch, commit or push
    #[arg(long)]
    no_commit: bool,
}

#[derive(Args)]
pub(crate) struct Groups {
    /// A group, repeated or comma-separated
    #[arg(
        short = 'g',
        long = "group",
        value_name = "GROUP",
        value_delimiter = ','
    )]
    groups: Vec<String>,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Set up Klavo in a repository
    Init {
        /// The name your team sees you by
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Add yourself, or replace your key
    Onboard {
        #[command(flatten)]
        groups: Groups,
        /// The name your team sees you by
        #[arg(long)]
        name: Option<String>,
        /// Pick a new salt, which gives you a new age key (for example after it leaked)
        #[arg(long)]
        new_key: bool,
        /// Accept without asking, for scripts
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Print a line a teammate can pass to `klavo add`
    Whoami {
        /// The name to print, if you aren't listed yet
        #[arg(long)]
        name: Option<String>,
    },
    /// Add someone from their `whoami` line
    Add {
        /// The line `klavo whoami` printed for them
        line: String,
        #[command(flatten)]
        groups: Groups,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Remove a person or machine from everything
    Remove {
        name: String,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Add a person or machine to one or more groups
    Grant {
        name: String,
        #[arg(value_name = "GROUP", required = true)]
        groups: Vec<String>,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Take a person or machine out of one or more groups
    Revoke {
        name: String,
        #[arg(value_name = "GROUP", required = true)]
        groups: Vec<String>,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Create, change or delete groups
    Group {
        #[command(subcommand)]
        command: GroupCmd,
    },
    /// Set where personal files go: each person and machine reads only their own
    #[command(group(
        clap::ArgGroup::new("what")
            .args(["globs", "off"])
            .required(true)
    ))]
    Personal {
        /// Patterns with `{name}` where each person's or machine's name goes, such as `secrets/personal/{name}/**`
        #[arg(value_name = "GLOB")]
        globs: Vec<String>,
        /// Turn personal folders off (refused while they hold files)
        #[arg(long)]
        off: bool,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Add a machine, such as CI
    Machine {
        #[command(subcommand)]
        command: MachineCmd,
    },
    /// Re-encrypt files for their group's members
    Sync {
        /// Accept without asking, for scripts
        #[arg(long)]
        yes: bool,
        /// Drop recipients Klavo doesn't know
        #[arg(long)]
        drop_unknown: bool,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Show people, groups and files, and what needs a sync
    Status,
    /// Set one value
    Set {
        /// The secret file
        file: String,
        /// The value's name (a top-level key)
        name: String,
    },
    /// Edit a file in your editor
    Edit {
        /// The secret file; created if it doesn't exist yet
        file: String,
    },
    /// Run a command with secrets as environment variables
    Run {
        #[command(flatten)]
        groups: Groups,
        /// The command and its arguments, after `--`
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Inspect your keys
    Key {
        #[command(subcommand)]
        command: KeyCmd,
    },
    /// Shell completions
    Completions { shell: clap_complete::Shell },
}

#[derive(Subcommand)]
pub(crate) enum GroupCmd {
    /// Create a group covering the given patterns
    Add {
        name: String,
        /// Patterns relative to the directory that holds .sops.yaml, such as `secrets/staging/**`
        #[arg(required = true, value_name = "GLOB")]
        globs: Vec<String>,
        /// A first member (repeatable); the default is you
        #[arg(short = 'm', long = "member", value_name = "NAME")]
        members: Vec<String>,
        /// Encrypt only `data` and `stringData`, for Kubernetes Secrets
        #[arg(long)]
        kubernetes: bool,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Replace a group's patterns, or change what its rules encrypt
    #[command(
        override_usage = "klavo group edit <NAME> [GLOB]... [--kubernetes | --no-kubernetes] [--no-commit]"
    )]
    #[command(group(
        clap::ArgGroup::new("change")
            .args(["globs", "kubernetes", "no_kubernetes"])
            .multiple(true)
            .required(true)
    ))]
    Edit {
        name: String,
        /// The new patterns, relative to the directory that holds .sops.yaml
        #[arg(value_name = "GLOB")]
        globs: Vec<String>,
        /// Encrypt only `data` and `stringData`, for Kubernetes Secrets
        #[arg(long, conflicts_with = "no_kubernetes")]
        kubernetes: bool,
        /// Encrypt every value again, as sops does by default
        #[arg(long)]
        no_kubernetes: bool,
        #[command(flatten)]
        commit: NoCommit,
    },
    /// Delete a group
    Remove {
        name: String,
        #[command(flatten)]
        commit: NoCommit,
    },
}

#[derive(Subcommand)]
pub(crate) enum MachineCmd {
    /// Add a machine; without --age Klavo generates its key
    Add {
        name: String,
        #[command(flatten)]
        groups: Groups,
        /// The machine's existing age public key (age1…)
        #[arg(long, value_name = "AGE_KEY")]
        age: Option<String>,
        #[command(flatten)]
        commit: NoCommit,
    },
}

#[derive(Subcommand)]
pub(crate) enum KeyCmd {
    /// The Ed25519 keys in every agent, and whom each belongs to
    List,
    /// Sign twice and compare, to confirm your key can hold an age key
    Check,
    /// Your age public key
    Show,
}

/// The command in `args` (without the program name), as the command line would parse it.
pub(crate) fn parse_command(args: &[String]) -> Result<Cmd, clap::Error> {
    let cli = Cli::try_parse_from(std::iter::once("klavo").chain(args.iter().map(String::as_str)))?;
    cli.command.ok_or_else(|| {
        Cli::command().error(
            clap::error::ErrorKind::MissingSubcommand,
            "a klavo command is needed",
        )
    })
}

/// Runs the command line and returns the exit code.
pub fn main() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            return e.exit_code();
        }
    };
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{}", render::error(&e));
            1
        }
    }
}

fn run(cli: Cli) -> Result<i32, Error> {
    let command = match cli.command {
        Some(Cmd::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "klavo", &mut std::io::stdout());
            return Ok(0);
        }
        Some(command) => Some(command),
        // The full-screen view needs a terminal on every stream.
        None if std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
            && std::io::stderr().is_terminal() =>
        {
            None
        }
        None => {
            let _ = Cli::command().print_help();
            return Ok(0);
        }
    };
    editor::sweep_stale(&std::env::temp_dir(), std::time::SystemTime::now());
    let cwd = std::env::current_dir().map_err(|source| Error::Io {
        path: "the current directory".into(),
        source,
    })?;
    let ws = Workspace::find(&cwd)?;
    let mut unlock = Unlock::from_environment()?;
    // Questions go to stderr and answers come from stdin: both must be a terminal.
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let labels = agent_labels(&unlock);
    let mut terminal = prompt::TerminalPrompt::new(labels.clone());
    if interactive {
        unlock.on_sign(Box::new(move |i| {
            if let Some(label) = labels.get(i) {
                eprintln!("{}", sign_line(label));
            }
        }));
    }
    let mut none = NoPrompt;
    let prompt: &mut dyn Prompt = if interactive {
        &mut terminal
    } else {
        &mut none
    };
    let mut sops = LazySops::new(Box::new(find_sops));
    let mut ctx = Ctx {
        ws: &ws,
        unlock: &mut unlock,
        prompt,
        key: cli.key.as_deref(),
        now: time::OffsetDateTime::now_utc(),
        sops: &mut sops,
    };
    match command {
        Some(command) => dispatch(&mut ctx, command, interactive, &cwd),
        None => tui::run(&mut ctx),
    }
}

/// The `sops` to use, saying on stderr when it has to be downloaded first.
fn find_sops() -> Result<crate::sops::Sops, Error> {
    let mut downloading = false;
    let found = crate::sops::resolve(&mut |pin, size| {
        downloading = true;
        eprint!("{}", download_line(pin.version, size));
        let _ = std::io::stderr().flush();
    });
    if downloading {
        // The error, if any, starts on a line of its own.
        eprintln!("{}", if found.is_ok() { " done" } else { "" });
    }
    found
}

/// What Klavo says before it downloads `sops`; `size` in bytes, 0 if unknown.
fn download_line(version: &str, size: u64) -> String {
    if size == 0 {
        format!("Downloading sops {version} for Klavo (one time)…")
    } else {
        let mb = size.div_ceil(1_000_000);
        format!("Downloading sops {version} for Klavo (one time, {mb} MB)…")
    }
}

/// Names the agents for the key list, indexed like `FoundKey::agent`.
fn agent_labels(unlock: &Unlock) -> Vec<String> {
    unlock
        .agents()
        .iter()
        .map(|a| format!("{} at {}", render::agent_kind(a.kind()), a.location()))
        .collect()
}

/// What Klavo says before an agent is asked to sign, which may wait for approval.
pub fn sign_line(agent_label: &str) -> String {
    format!(
        "Approve Klavo's signature request in your password manager ({})…",
        clean_line(agent_label)
    )
}

/// Prints a result; a failed push goes to stderr and exits 1.
fn finish((text, failed): (String, bool)) -> i32 {
    if failed {
        eprint!("{text}");
        1
    } else {
        print!("{text}");
        0
    }
}

/// A failure of the terminal itself.
pub(crate) fn io_err(source: std::io::Error) -> Error {
    Error::Io {
        path: "the terminal".into(),
        source,
    }
}

pub(crate) fn dispatch(
    ctx: &mut Ctx,
    command: Cmd,
    interactive: bool,
    cwd: &Path,
) -> Result<i32, Error> {
    Ok(match command {
        Cmd::Init { name, commit } => finish(render::changed(&ops::init(
            ctx,
            name.as_deref(),
            commit.no_commit,
        )?)),
        Cmd::Onboard {
            groups,
            name,
            new_key,
            yes,
            commit,
        } => onboard(
            ctx,
            &groups.groups,
            name.as_deref(),
            new_key,
            yes,
            commit.no_commit,
        )?,
        Cmd::Whoami { name } => {
            println!(
                "{}",
                clean_line(&ops::whoami(ctx, name.as_deref())?.to_string())
            );
            0
        }
        Cmd::Add {
            line,
            groups,
            commit,
        } => finish(render::changed(&ops::add(
            ctx,
            &line,
            &groups.groups,
            commit.no_commit,
        )?)),
        Cmd::Remove { name, commit } => {
            finish(render::removed(&ops::remove(ctx, &name, commit.no_commit)?))
        }
        Cmd::Grant {
            name,
            groups,
            commit,
        } => finish(render::changed(&ops::grant(
            ctx,
            &name,
            &groups,
            commit.no_commit,
        )?)),
        Cmd::Revoke {
            name,
            groups,
            commit,
        } => finish(render::changed(&ops::revoke(
            ctx,
            &name,
            &groups,
            commit.no_commit,
        )?)),
        Cmd::Group { command } => group(ctx, command)?,
        Cmd::Personal { globs, off, commit } => finish(render::changed(&ops::personal(
            ctx,
            (!off).then_some(globs.as_slice()),
            commit.no_commit,
        )?)),
        Cmd::Machine {
            command:
                MachineCmd::Add {
                    name,
                    groups,
                    age,
                    commit,
                },
        } => {
            let added =
                ops::machine_add(ctx, &name, &groups.groups, age.as_deref(), commit.no_commit)?;
            match &added.generated {
                Some(key) => render::write_machine_key(&mut std::io::stdout().lock(), &name, key)
                    .map_err(|source| Error::Io {
                    path: "standard output".into(),
                    source,
                })?,
                None => println!("{}", render::sentence(&added.changed.summary)),
            }
            // The key is shown first: `.sops.yaml` lists it even when
            // committing failed.
            match &added.publish_error {
                Some(e) => {
                    eprintln!("{}", render::error(e));
                    1
                }
                None => finish(render::published(&added.changed.published)),
            }
        }
        Cmd::Sync {
            yes,
            drop_unknown,
            commit,
        } => sync(ctx, yes, drop_unknown, commit.no_commit)?,
        Cmd::Status => status(ctx)?,
        Cmd::Set { file, name } => {
            // A path outside the repository is refused before asking for the value.
            repo_path(ctx.ws, cwd, &file)?;
            let stdin = std::io::stdin();
            let value = match value_source(stdin.is_terminal(), std::io::stderr().is_terminal())? {
                ValueSource::Prompt => ctx
                    .prompt
                    .secret(&format!("Value for {}", clean_line(&name)))?,
                ValueSource::Stdin => read_value(&mut stdin.lock())?,
            };
            set_value(ctx, cwd, &file, &name, value)?
        }
        Cmd::Edit { file } => {
            let path = repo_path(ctx.ws, cwd, &file)?;
            match editor::edit(ctx, &path, interactive)? {
                SaveOutcome::Saved {
                    plain,
                    kubernetes_hint,
                } => {
                    println!("Saved `{}`, with a new data key.", clean_line(&path));
                    print!("{}", render::plain_keys_line(&plain));
                    print!("{}", render::kubernetes_hint(kubernetes_hint.as_deref()));
                }
                SaveOutcome::Created {
                    file,
                    plain,
                    kubernetes_hint,
                } => {
                    println!(
                        "Created `{}`, encrypted for {}.",
                        clean_line(&path),
                        render::new_file_readers(&file)
                    );
                    print!("{}", render::plain_keys_line(&plain));
                    print!("{}", render::kubernetes_hint(kubernetes_hint.as_deref()));
                }
                SaveOutcome::Unchanged => println!("No changes: nothing was written."),
            }
            0
        }
        Cmd::Run { groups, command } => {
            let env = ops::run::env_for(ctx, &groups.groups)?;
            for note in &env.notes {
                eprintln!("klavo: {}", clean_line(note));
            }
            let _held = signals::hold(signals::Hold::Run);
            ops::run::spawn(&command, env)?
        }
        Cmd::Key { command } => match command {
            KeyCmd::List => {
                let list = ops::key_list(ctx)?;
                print!("{}", render::key_list(&list, ctx.unlock.machine()));
                0
            }
            KeyCmd::Check => {
                ops::key_check(ctx)?;
                println!("Your SSH key signs the same way every time: it can hold your age key.");
                0
            }
            KeyCmd::Show => {
                println!("{}", clean_line(&ops::key_show(ctx)?));
                0
            }
        },
        Cmd::Completions { .. } => unreachable!("handled before the workspace is opened"),
    })
}

fn group(ctx: &mut Ctx, command: GroupCmd) -> Result<i32, Error> {
    let changed = match command {
        GroupCmd::Add {
            name,
            globs,
            members,
            kubernetes,
            commit,
        } => ops::group_add(ctx, &name, &globs, &members, kubernetes, commit.no_commit)?,
        GroupCmd::Edit {
            name,
            globs,
            kubernetes,
            no_kubernetes,
            commit,
        } => {
            let rules = match (kubernetes, no_kubernetes) {
                (true, _) => Some(true),
                (_, true) => Some(false),
                _ => None,
            };
            ops::group_edit(ctx, &name, &globs, rules, commit.no_commit)?
        }
        GroupCmd::Remove { name, commit } => ops::group_remove(ctx, &name, commit.no_commit)?,
    };
    Ok(finish(render::changed(&changed)))
}

/// `status`, exiting 3 when something needs attention.
fn status(ctx: &mut Ctx) -> Result<i32, Error> {
    let st = ops::status(ctx)?;
    let you = you(ctx, &st, false);
    print!("{}", render::status(&st, &you));
    Ok(if st.needs_attention() { 3 } else { 0 })
}

/// Who you are, for the full-screen view: as `status` says it, and which
/// agent holds your key.
pub(crate) fn you_line(ctx: &mut Ctx, st: &Status) -> String {
    you(ctx, st, true)
}

/// Who you are: your name and key, the machine key, or why Klavo couldn't
/// tell. With `via`, also the agent that holds your key.
fn you(ctx: &mut Ctx, st: &Status, via: bool) -> String {
    if let Some(me) = &st.me {
        let key = format!("ssh-ed25519 {}", me.key.key.fingerprint());
        let agent = if via {
            match agent_labels(ctx.unlock).get(me.key.agent) {
                Some(label) => format!(" via {}", clean_line(label)),
                None => String::new(),
            }
        } else {
            String::new()
        };
        return match &me.name {
            Some(name) => format!("{} ({key}){agent}", clean_line(name)),
            None => {
                format!("not in .sops.yaml yet ({key}){agent}: run `klavo onboard` to add yourself")
            }
        };
    }
    if st.machine {
        let k = &st.klavo;
        let ids = ctx
            .unlock
            .identities(&[], None, &mut NoPrompt)
            .unwrap_or_default();
        let mine: Vec<String> = ids.iter().map(|i| i.to_public().to_string()).collect();
        let named = k
            .machines
            .iter()
            .map(|m| (&m.name, &m.age))
            .chain(k.people.iter().map(|p| (&p.name, &p.age)))
            .find(|(_, age)| mine.contains(age));
        return match named {
            Some((name, _)) => format!("machine key of {}", clean_line(name)),
            None => "machine key (not listed in .sops.yaml)".into(),
        };
    }
    if ctx.unlock.agents().is_empty() {
        let unreachable: Vec<String> = ctx
            .unlock
            .unreachable()
            .iter()
            .map(|u| format!("{}: {}", clean_line(&u.location), clean_line(&u.reason)))
            .collect();
        return if unreachable.is_empty() {
            "unknown: no SSH agent found; open your password manager and enable its SSH agent, or set KLAVO_AGE_KEY".into()
        } else {
            format!(
                "unknown: no SSH agent could be reached ({})",
                unreachable.join("; ")
            )
        };
    }
    match ctx.unlock.keys() {
        Err(e) => format!("unknown: {}", clean_line(&e.to_string())),
        Ok(keys) if !keys.iter().any(|k| k.key.is_ed25519()) => {
            "unknown: your SSH agents hold no Ed25519 key; add one in your password manager".into()
        }
        Ok(_) => "unknown: your agents hold several keys and Klavo won't guess; pass --key <fingerprint> (see `klavo key list`)".into(),
    }
}

/// `onboard`: works out the change. When it changes your own age key, shows
/// what re-encrypting your files for the new one does, or which files
/// nobody can re-encrypt, and asks (or takes `--yes`); then writes it.
fn onboard(
    ctx: &mut Ctx,
    groups: &[String],
    name: Option<&str>,
    new_key: bool,
    yes: bool,
    no_commit: bool,
) -> Result<i32, Error> {
    let planned = ops::onboard_plan(ctx, groups, name, no_commit, new_key, yes)?;
    if let Some(plan) = planned.reencrypts() {
        let text = render::sync_plan(plan, planned.klavo());
        if !text.is_empty() {
            println!("{text}");
        }
        let n = render::files_to_write(plan, false);
        if plan
            .files
            .iter()
            .any(|f| f.is_written(false) && !f.unknown.is_empty())
        {
            println!(
                "Keeping the keys Klavo doesn't know (`klavo sync --drop-unknown` drops them)."
            );
        }
        if !planned.outside().is_empty() {
            print!("{}", render::onboard_outside(planned.outside()));
        }
        let asks = n > 0 || !planned.outside().is_empty();
        if asks && !yes && !ctx.prompt.confirm(&render::onboard_question(&planned))? {
            return Err(Error::Cancelled);
        }
    }
    if !planned.alone().is_empty() {
        print!("{}", render::onboard_alone(planned.alone()));
        if !yes && !ctx.prompt.confirm("List a new age key anyway?")? {
            return Err(Error::Cancelled);
        }
    }
    Ok(finish(render::onboarded(&ops::onboard_apply(
        ctx, planned,
    )?)))
}

/// `sync`: shows the plan, asks (or takes `--yes`), then re-encrypts.
fn sync(ctx: &mut Ctx, yes: bool, drop_flag: bool, no_commit: bool) -> Result<i32, Error> {
    let plan = ops::plan(ctx, no_commit)?;
    let klavo = ctx
        .ws
        .load()?
        .and_then(|s| s.klavo().cloned())
        .ok_or(Error::NoKlavoSection)?;
    let text = render::sync_plan(&plan, &klavo);
    if !text.is_empty() {
        println!("{text}");
    }
    // Files you can't read, and files whose rules change sync can't check
    // (INI), are skipped, and make it exit 1 once the rest are done.
    let skipped = if plan.unreadable.is_empty() && plan.blocked.is_empty() {
        0
    } else {
        1
    };
    // `--yes` asks nothing: unknown keys stay unless `--drop-unknown`.
    let unknown = plan.files.iter().any(|f| !f.unknown.is_empty());
    let mut drop_unknown = drop_flag;
    if unknown && !ctx.ws.in_git {
        // Without the history of `.sops.yaml`, Klavo can't name them.
        println!(
            "Outside a git repository, Klavo doesn't know who was listed before: some of these keys may be people or machines removed from `.sops.yaml`."
        );
    }
    if unknown && !drop_unknown && !yes && ctx.prompt.interactive() {
        drop_unknown = ctx.prompt.confirm("Drop these keys Klavo doesn't know?")?;
    }
    if unknown && !drop_unknown {
        println!("Keeping the keys Klavo doesn't know (`--drop-unknown` drops them).");
    }
    let n = render::files_to_write(&plan, drop_unknown);
    // Listed whenever they'll be committed; `--yes` only lists them.
    let leftovers = if no_commit { 0 } else { plan.leftovers.len() };
    if n == 0 && leftovers == 0 {
        println!("Nothing to re-encrypt.");
        return Ok(skipped);
    }
    let question = if n == 0 {
        print!("{}", render::leftovers(&plan.leftovers, false));
        format!("Commit the {} above?", render::files(leftovers))
    } else if leftovers == 0 {
        format!("Re-encrypt {}?", render::files(n))
    } else {
        print!("{}", render::leftovers(&plan.leftovers, true));
        format!(
            "Re-encrypt {} and commit the {} above with {}?",
            render::files(n),
            render::files(leftovers),
            if n == 1 { "it" } else { "them" }
        )
    };
    if !yes && !ctx.prompt.confirm(&question)? {
        return Err(Error::Cancelled);
    }
    let synced = ops::apply(ctx, &plan, drop_unknown, no_commit)?;
    if n > 0 {
        println!("Re-encrypted {}.", render::files(synced.written.len()));
    }
    let code = match &synced.published {
        Some(p) => finish(render::published(p)),
        None => {
            println!("Nothing was committed.");
            0
        }
    };
    Ok(code.max(skipped))
}

/// Where `set` takes its value from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueSource {
    /// Typed, hidden, in the terminal.
    Prompt,
    /// Piped in.
    Stdin,
}

/// Where `set` reads the value: hidden at the prompt when stdin and stderr
/// are terminals, from a pipe otherwise. A terminal on stdin without one on
/// stderr would echo the value as it's typed, so that is refused.
pub fn value_source(stdin_tty: bool, stderr_tty: bool) -> Result<ValueSource, Error> {
    match (stdin_tty, stderr_tty) {
        (true, true) => Ok(ValueSource::Prompt),
        (true, false) => Err(Error::ValueNeedsPipe),
        (false, _) => Ok(ValueSource::Stdin),
    }
}

/// A value from standard input, without one trailing `\n` or `\r\n`. The
/// buffer never grows in place, so no copy of the value is left behind.
pub fn read_value(input: &mut dyn Read) -> Result<Zeroizing<String>, Error> {
    let stdin_err = |source| Error::Io {
        path: "standard input".into(),
        source,
    };
    let mut buf = Zeroizing::new(vec![0u8; 4096]);
    let mut len = 0;
    loop {
        if len == buf.len() {
            let mut bigger = Zeroizing::new(vec![0u8; buf.len() * 2]);
            bigger[..len].copy_from_slice(&buf[..len]);
            buf = bigger;
        }
        match input.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(stdin_err(e)),
        }
    }
    let mut end = len;
    if buf[..end].ends_with(b"\r\n") {
        end -= 2;
    } else if buf[..end].ends_with(b"\n") {
        end -= 1;
    }
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| Error::CantUse {
        path: "standard input".into(),
        reason: "the value isn't UTF-8 text: pipe in text, then run the command again".into(),
    })?;
    let mut value = Zeroizing::new(String::with_capacity(text.len()));
    value.push_str(text);
    Ok(value)
}

/// What `klavo set` does once it has the value: `file` is relative to `cwd`.
pub(crate) fn set_value(
    ctx: &mut Ctx,
    cwd: &Path,
    file: &str,
    name: &str,
    value: Zeroizing<String>,
) -> Result<i32, Error> {
    let path = repo_path(ctx.ws, cwd, file)?;
    let ops::SetOutcome {
        created,
        plain,
        kubernetes_hint,
    } = ops::set(ctx, &path, name, value)?;
    match created {
        Some(f) => println!(
            "Set {} in `{}`, a new file encrypted for {}.",
            clean_line(name),
            clean_line(&path),
            render::new_file_readers(&f)
        ),
        None => println!(
            "Set {} in `{}`, with a new data key.",
            clean_line(name),
            clean_line(&path)
        ),
    }
    print!("{}", render::plain_keys_line(&plain));
    print!("{}", render::kubernetes_hint(kubernetes_hint.as_deref()));
    Ok(0)
}

/// A path given on the command line (relative to the current directory) as
/// Klavo names it: relative to the directory of `.sops.yaml`, `/`-separated.
pub fn repo_path(ws: &Workspace, cwd: &Path, arg: &str) -> Result<String, Error> {
    let outside = || Error::NotKlavos {
        path: clean_line(arg).into_owned(),
    };
    let base = dunce::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let mut abs = PathBuf::new();
    for c in base.join(arg).components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                abs.pop();
            }
            other => abs.push(other),
        }
    }
    let rel = abs.strip_prefix(&ws.config_dir).map_err(|_| outside())?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if parts.is_empty() {
        return Err(outside());
    }
    Ok(parts.join("/"))
}
