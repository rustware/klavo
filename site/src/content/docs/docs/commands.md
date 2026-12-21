---
title: Command reference
description: Every Klavo command and flag.
---

Running `klavo` with no arguments opens a full-screen terminal view of people, groups and files. Every action there is also a command, listed below. Commands never prompt when they aren't run in a terminal: pass the flags they need instead.

| Command | What it does |
|---|---|
| [`klavo init`](#klavo-init) | Set up Klavo in a repository |
| [`klavo onboard`](#klavo-onboard) | Add yourself, or replace your key |
| [`klavo whoami`](#klavo-whoami) | Print a line a teammate can pass to `klavo add` |
| [`klavo add`](#klavo-add) | Add someone from their `whoami` line |
| [`klavo remove`](#klavo-remove) | Remove a person or machine from everything |
| [`klavo grant`, `klavo revoke`](#klavo-grant-and-klavo-revoke) | Change group membership |
| [`klavo group`](#klavo-group) | Create, change or delete groups |
| [`klavo machine add`](#klavo-machine-add) | Add a machine, such as CI |
| [`klavo sync`](#klavo-sync) | Re-encrypt files for their group's members |
| [`klavo status`](#klavo-status) | Show people, groups and files, and what needs a sync |
| [`klavo set`](#klavo-set) | Set one value |
| [`klavo edit`](#klavo-edit) | Edit a file in your editor |
| [`klavo run`](#klavo-run) | Run a command with secrets as environment variables |
| [`klavo key`](#klavo-key) | Inspect your keys |
| [`klavo completions`](#klavo-completions) | Shell completions |

**Approvals** below says how many times your password manager asks you to approve.

## The full-screen view

```text
klavo [--key <fingerprint>]
```

Plain `klavo` in a terminal opens a full-screen view of the repository: who you are and which password manager holds your key, the **People & machines** with the groups each is in on the line under their name, and the **Secrets** with each file's group (for a file in a personal folder, whose it is) and state. A line above them says who still needs to run `klavo onboard` and how many files need attention, and offers `s` when a sync would fix them. Groups that don't fit on a member's line are counted, as in `default, staging (+4)`; the dialog `g` opens lists every group. With [personal folders](team.md#personal-secrets) on, the bottom of the Secrets list names your folder and how many files it holds, also before it exists. When standard input, output or error isn't a terminal, `klavo` prints the help instead and exits with 0.

| Key | What it does | The command it runs |
|---|---|---|
| `o` | Onboard yourself, into the groups you tick | `klavo onboard` |
| `w` | Print your `whoami` line | `klavo whoami` |
| `a` | Add someone from the line they pasted, into the groups you tick | `klavo add` |
| `g` | Add the selected person or machine to the groups you tick, or take them out of the groups you untick (one or the other per step) | `klavo grant`, `klavo revoke` |
| `d` | Remove the selected person or machine, after you type `y` | `klavo remove` |
| `s` | Re-encrypt what needs it | `klavo sync` |
| `e` | Edit the selected file in your editor | `klavo edit` |
| `c` | Create a file and edit it | `klavo edit` |
| `v` | Set one value in the selected file | `klavo set` |
| `n` | Create a group from a name and its patterns, and whether it holds Kubernetes Secrets | `klavo group add` |
| `t` | Tick the groups that hold Kubernetes Secrets, so only `data` and `stringData` are encrypted (one group per step) | `klavo group edit --kubernetes`, `--no-kubernetes` |
| `p` | Turn on personal folders, or change their patterns | `klavo personal` |
| `i` | Set up Klavo, when the repository has no `.sops.yaml` or one that isn't set up for Klavo yet | `klavo init` |
| `r` | Look at the repository again | |
| `?` | Show the keys | |
| `q`, Ctrl-C | Quit | |

Tab switches between the two lists, ↑ and ↓ (or `j` and `k`) move, and Esc closes a dialog. `e` and `v` act on the selected file, and `g` and `d` on the selected person or machine, whichever list you're in.

Every action runs its command in the normal terminal: the view puts the full screen away, prints the command line, and runs it, so its questions, approvals and output are the command's own. Then it waits for Enter and comes back with a fresh look at the repository. A command that fails prints its error there; the view stays open. The value for `v` is typed in the view, hidden, one `•` per character, and goes straight to `klavo set`.

Paths you type in the view, such as the file `c` creates, are relative to the folder that holds `.sops.yaml`. Keys that arrive faster than anyone types, as a paste does in a terminal without bracketed paste, never act on their own: pasted text goes into the line you're typing, and you press Enter yourself.

The view itself asks for no approval: it only reads `.sops.yaml` and the files. Klavo derives your key once per session, so after the first action that needs it, later actions don't ask again to derive it; quitting forgets it.

## Options every command takes

```text
--key <fingerprint>
```

Picks which of your SSH keys to use, by fingerprint (`SHA256:…`), when your password managers hold several. `klavo key list` shows them. Without it, Klavo uses the key `.sops.yaml` lists for you, and asks you to choose when it can't tell.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | An error, or you declined a confirmation. The message says what to run next. |
| 2 | Wrong usage: an unknown flag, a missing argument. |
| 3 | `klavo status` found something that needs attention. |
| the command's | `klavo run` exits with its command's exit code, or 128 plus the signal number if a signal ended it (Unix). |
| 129, 143 | `klavo edit` ended because the terminal went away (129) or Klavo was terminated (143). |

## Commands that change access

`init`, `onboard`, `add`, `remove`, `grant`, `revoke`, `group`, `personal`, `machine add` and `sync` change who can read what. Each of them:

1. refuses to start if the files it would touch have unrelated changes,
2. creates a branch `klavo/<action>-<name>` and commits (except `sync` on a branch that isn't the default one, which commits there),
3. pushes and prints a link to open a pull request.

`--no-commit` skips steps 2 and 3 and leaves the changes in your working tree.

Outside a git repository, or when git isn't installed, these commands skip all three steps: they make the change and say that nothing was committed. See [Without git](concepts.md#without-git).

If the commit fails, for example because a pre-commit hook refuses it, the changed files stay in your working tree, and Klavo names the branch it's on and the files, with the commands that keep the change (`git commit -- <files>`, then push) or undo it (`git checkout <previous branch>` and `git branch -D <branch>`). `machine add` still shows the key it generated, first, because `.sops.yaml` already lists it.

If `sync` stops partway, for example because a file can't be written, the files it already re-encrypted stay as they are. Fix the problem and run `klavo sync` again: it re-encrypts the rest and commits them all together.

## `klavo init`

```text
klavo init [--name <name>] [--no-commit]
```

Sets up a repository: a `.sops.yaml` with a group named `default` covering `secrets/**`, you as its member, and a short `secrets/README.md` for your teammates. `--name` sets the name your team sees you by; without it Klavo uses your user name, and asks for `--name` if that isn't a valid name. In a repository that already has a `.sops.yaml`, adopts it instead; see [Adopting an existing `.sops.yaml`](existing-sops.md).

Picks a random salt for your entry. Approvals: 3: two to derive your key and check it, one to sign your entry's [proof](concepts.md#proofs).

## `klavo onboard`

```text
klavo onboard [-g <group>]… [--name <name>] [--new-key] [--yes] [--no-commit]
```

Adds you to `.sops.yaml`, or replaces your key if you're already listed. Picks your key from your password manager, checks that it signs consistently, and adds you to the groups given with `-g` (`--group`; repeat it or separate groups with commas). `--name` sets the name your team sees you by; without it Klavo uses the name `.sops.yaml` lists for this SSH key, else your user name. With a new SSH key, pass the name you're listed under with `--name` to replace your entry, and pick the new key with `--key <fingerprint>` while an agent still holds the old one: otherwise Klavo picks the key `.sops.yaml` lists for you, which is the old one.

If the name is already listed with another SSH key, `onboard` replaces that person's keys, and starts its output with a warning saying so. If you aren't that person, don't merge the pull request: close it and run `klavo onboard --name <your name>`.

If you're listed with these keys and your entry is valid, `onboard` keeps your salt and your age key. If your proof or your salt is missing or doesn't match, `onboard` picks a fresh salt, signs a new proof and lists a new age key. That's what to do when `sync` or `status` names you.

`--new-key` always picks a new salt, so you get a new age key from the same SSH key, for example after an age key leaked.

When `onboard` lists a new age key for you, it first derives your age key with the salt your entry has now. If that gives the age key your entry lists, `onboard` re-encrypts the files that key can read for the new one, in the same commit as your entry, the way `klavo sync` would:

- It shows who gains and who loses access: your new key gains it, and `<name>'s previous key (age1…)` loses it.
- It asks `List your new age key and re-encrypt N files for it?` (`…for it and for <names>?` when others gain access too), and continues only on an explicit `y`.
- `--yes` accepts without asking, for scripts. Without a terminal and without `--yes`, `onboard` refuses as soon as it knows it will ask, before asking for more approvals. It says what `--yes` would do: the files it would re-encrypt, the groups whose files would become unreadable, and the files outside Klavo's groups it would leave behind.
- Your previous age key only decrypts, in memory; it's never listed or printed.
- Files outside Klavo's groups that your current age key reads aren't re-encrypted. `onboard` names them before it asks, so you can move them under one of your groups' paths first.

Before it writes anything, `onboard` stops, changing nothing, when:

- re-encrypting would give someone whose entry isn't valid access to a file that doesn't list their age key yet,
- files to re-encrypt have uncommitted changes,
- an earlier sync left re-encrypted files uncommitted (commit or discard them with git first),
- a file only your current age key reads couldn't be re-encrypted. It names each such file and why.

If your entry has no salt, or its salt doesn't give the age key it lists, `onboard` can't read your files to re-encrypt them. In a group with files where you're the only person, nobody else can either: `onboard` says so and asks before it lists the new key (`--yes` accepts). If you have an earlier copy of your entry's `salt:` line, put it back and run `onboard` again instead. For the other groups, it says to have a teammate run `klavo sync` on the branch.

Approvals: 2 to derive your key and check it, 1 more to sign your entry's proof when your entry changes, and 1 more before those when your own entry, with a salt, gets a new age key. Re-encrypting asks for nothing more. See [Working as a team](team.md#onboarding-a-teammate-in-one-pull-request).

## `klavo whoami`

```text
klavo whoami [--name <name>]
```

Prints one line with six parts: your name, `ssh-ed25519`, your SSH public key, age public key, salt and proof, for a teammate to pass to `klavo add`:

```text
ben ssh-ed25519 AAAA… age1… AAECAwQFBgcICQoLDA0ODw U1NIU0lH…
```

Contains no secret. If you aren't listed yet, each run picks a new salt, so two runs print different lines; either works with `klavo add`. The name it prints is the one given with `--name`, else the name `.sops.yaml` lists for your SSH key, else your user name.

Approvals: 2: one to derive your key, one to sign the proof.

## `klavo add`

```text
klavo add '<whoami line>' [-g <group>]… [--no-commit]
```

Adds a person from their `whoami` line, to the groups given with `-g` (repeated or comma-separated). Checks the line's proof first and refuses a line that was changed or cut short. Refuses a name or key that's already listed.

Approvals: 0.

## `klavo remove`

```text
klavo remove <name> [--no-commit]
```

Removes a person or machine from every group and from `.sops.yaml`, and lists every secret they could read so your team can decide what to rotate. Run `klavo sync` afterwards to re-encrypt those files with new data keys: Klavo recognizes the removed person's key from the history of `.sops.yaml`, so `sync` finds the files they could read even though they're no longer listed.

Approvals: 0.

## `klavo grant` and `klavo revoke`

```text
klavo grant <name> <group>… [--no-commit]
klavo revoke <name> <group>… [--no-commit]
```

Adds a person or machine to one or more groups, or takes them out of them. Several groups make one change: one commit on one branch, named after all of them (`klavo/grant-<name>-<group>-<group>`). Nothing changes unless every group can take the change: a group that doesn't exist, someone who is already in a group they're being added to (or isn't in one they're being taken out of), or the last member of a group stops the whole command. Files are re-encrypted by the next `klavo sync`.

Approvals: 0.

## `klavo group`

```text
klavo group add <name> <glob>… [-m <name>]… [--kubernetes] [--no-commit]
klavo group edit <name> [<glob>…] [--kubernetes | --no-kubernetes] [--no-commit]
klavo group remove <name> [--no-commit]
```

`add` creates a group covering the given patterns. Its first member is you, or the people and machines named with `-m` (`--member`, repeatable) instead. If Klavo can't tell who you are and you gave no `-m`, it stops and asks for one. `edit` replaces a group's patterns, changes its rules, or both. `remove` deletes a group.

`--kubernetes` makes the group's rules encrypt only `data` and `stringData` (`encrypted_regex: "^(data|stringData)$"`), for Kubernetes Secrets. `--no-kubernetes` on `edit` goes back to sops's default, which encrypts every value. Run `klavo sync` afterwards to re-encrypt the group's files with the new rules. See [Kubernetes Secrets](team.md#kubernetes-secrets).

Patterns are globs relative to the directory that holds `.sops.yaml`, such as `secrets/staging/**` or `deploy/prod/*.sops.yaml`. That is usually the repository root; in a monorepo with `.sops.yaml` in `infra/`, a pattern `secrets/**` covers `infra/secrets/…`. Klavo refuses patterns that overlap another group's, naming the files that would match both, and patterns that match a file it can't keep in line with the group: one that also uses something other than age (KMS, PGP, …). Groups may cover INI and binary files (see [Which files Klavo manages](existing-sops.md#which-files-klavo-manages)).

Approvals: 0.

## `klavo personal`

```text
klavo personal <glob>… [--no-commit]
klavo personal --off [--no-commit]
```

Gives every person and machine a personal folder, encrypted for them alone. Each pattern holds `{name}` where the name goes, such as `secrets/personal/{name}/**`. Running it again with other patterns replaces them. `--off` turns personal folders off, and is refused while any personal file exists. Klavo refuses patterns that overlap a group's or each other's, for any name. Folders aren't created: the first `klavo set` or `klavo edit` in one creates it. See [Personal secrets](team.md#personal-secrets).

Turning personal folders on makes the `klavo:` section of `.sops.yaml` `version: 2`, which Klavo 0.1 refuses, so everyone on the team needs a Klavo that knows them.

Approvals: 0.

## `klavo machine add`

```text
klavo machine add <name> [-g <group>]… [--age <age1…>] [--no-commit]
```

Adds a machine to the groups given with `-g` (repeated or comma-separated). Without `--age`, Klavo generates a new age key and prints its private half **once**:

```text
Machine deploy added. Its private key, shown only this once:

AGE-SECRET-KEY-1…

Store it as a secret in your CI (for example a GitHub Actions secret) and expose it to Klavo as KLAVO_AGE_KEY.
```

With `--age`, it adds an existing public key, such as a cluster's, and prints no key. See [Machines and CI](ci.md).

Approvals: 0.

## `klavo sync`

```text
klavo sync [--yes] [--drop-unknown] [--no-commit]
```

Re-encrypts every file whose recipients differ from its group's members. Before changing anything it shows who gains and who loses access, per group and file, by name and key fingerprint, then asks `Re-encrypt N files?` and continues only on an explicit `y`. `--yes` accepts without asking, for scripts.

A file someone loses access to gets a new data key. The confirmation says why a key loses access: a person removed from `.sops.yaml` appears as `<name> (former member age1…) loses access`, and a key replaced by `klavo onboard` for someone who is still listed as `<name>'s previous key (age1…) loses access`.

Recipients Klavo doesn't know get their own question, `Drop these keys Klavo doesn't know?`. They stay in the files unless you answer yes or pass `--drop-unknown`. With `--yes`, or when you aren't in a terminal, Klavo asks nothing: it keeps them unless you pass `--drop-unknown`, and says so.

Before anything else, `sync` checks every person's proof. If an entry's salt or proof is missing or doesn't match its keys, it refuses, naming the person; what they do then is in [Proofs](concepts.md#proofs).

Files you can't read, because you aren't a recipient, are listed and skipped, and `sync` then exits with 1. So are files Klavo won't re-encrypt, each with what to do about it: one that isn't encrypted, can't be read, also uses KMS, PGP or other non-age keys, is an INI file with syntax Klavo can't check, or is an INI file whose encryption rules differ from its group's. For that last kind, re-encrypt it with `sops` by hand. A file whose first matching creation rule in `.sops.yaml` isn't its group's is listed under `Won't re-encrypt these files:` too, because `sops` would not encrypt it the way the group says.

The plan has more than who gains and loses access:

- When a file's encryption rules change, it shows them old to new: ``Encryption rules change from `…` to `…` ``, with the files it covers.
- It flags files that people who already read the rest of their group gain access to, because such a file may have been copied from another group or repository. Check where it came from. This is information: it doesn't stop the sync, and `--yes` works as before. It can't flag a file when the only person gaining access is new to the group. The `gains access` block still shows them.
- It names the variables `klavo run` would set that the branch adds or removes, per group, under ``Variables `klavo run` would set that changed since `main`:`` (or `since the last commit` on the default branch). This is information too; see [Who can add variables](run.md#who-can-add-variables).

`sync` uses `.sops.yaml` as it is in your working tree, so it can run on someone's onboarding branch. On a branch other than the default one it commits on that branch and pushes it to its upstream; on the default branch it creates a new branch. It refuses to commit while `.sops.yaml` has uncommitted changes; commit them first, or use `--no-commit`.

If a sync stops midway, the files it already re-encrypted stay in your working tree, uncommitted. The next `sync` lists them under `Also committing N files an earlier sync re-encrypted but didn't commit:` and commits them along with the rest, after the same question; if nothing else needs re-encrypting, it lists them as `Committing N files …` and commits just those. When `sync` is about to write or commit something, any other uncommitted change to a file in one of Klavo's groups, such as a value you set and haven't committed yet, makes it stop before it asks anything: commit or stash it first, or use `--no-commit`. When there is nothing to re-encrypt and nothing left over, it prints `Nothing to re-encrypt.` and leaves such changes alone.

`sync` handles YAML, JSON, dotenv, INI and binary files. It keeps every value line of a file unchanged when it only adds people, so the diff touches only the `sops:` metadata; when it removes someone or changes the rules, the file gets a new data key.

A `sync` that has nothing to do never needs `sops`, so it downloads nothing.

Approvals: 1.

## `klavo status`

```text
klavo status
```

Shows who you are, the people, the machines, the groups with their members (and whether a group encrypts only Kubernetes `data` and `stringData`), the personal folders' patterns, and every secret file with its group (or, in a personal folder, whose it is) and its state: *needs sync*, *has recipients Klavo doesn't know*, *not encrypted*, *can't be read*, *uses keys other than age*, *uses INI syntax Klavo can't check*, *linked or duplicated*, *up to date*, *not managed by Klavo*, or *no group*.

Exits with 3 when something needs attention: a person whose entry has no valid salt or proof (listed under `needs attention`, below the people), a file that needs a sync, has recipients Klavo doesn't know, isn't encrypted, can't be read, is linked or duplicated, or, inside one of your groups, uses KMS, PGP or another non-age key type, or INI syntax Klavo can't check. It exits with 0 otherwise, so you can use it as a CI check.

Klavo refuses symbolic links, and two paths that are the same file on disk: such files are shown as *linked or duplicated*, and no command reads or changes them. Put the file itself in the repository, and keep one path for it. A file in a group whose first matching creation rule in `.sops.yaml` isn't its group's shows as *not managed by Klavo*, with that reason; that alone doesn't make `status` exit 3. `status` also names creation rules in `.sops.yaml` that were edited by hand. They don't list their group's keys and paths, so plain `sops` would encrypt new files differently. Check who changed them. Klavo writes them again with its next change to `.sops.yaml`.

After the files, `status` names the variables `klavo run` would set that your branch adds or removes compared with the default branch, or, on the default branch, compared with the last commit, per group. That is information: it doesn't change the exit code. See [Who can add variables](run.md#who-can-add-variables).

Approvals: 0.

## `klavo set`

```text
klavo set <file> <name>
```

Sets one value. In a terminal you type it, hidden; otherwise it's read from standard input, and a single trailing newline is dropped:

```sh
printf %s "$TOKEN" | klavo set secrets/app.env API_TOKEN
```

There's no flag for the value, so it never shows up in your process list or shell history. If your standard input is a terminal but your standard error isn't, Klavo can't show the prompt and asks you to pipe the value in.

`<name>` is a top-level key. In a Kubernetes Secret (`kind: Secret`) it goes into `stringData`. In a group created with `--kubernetes`, `set` only writes into Kubernetes Secrets: create one with `klavo edit` first. An existing key keeps its place and its comments; a new one is added at the end. The value is always stored as a string. A file that doesn't exist yet is created, encrypted for the members of the group whose patterns cover it, or, in a personal group, for the member whose folder it's in.

`set` works on YAML, JSON and dotenv files, and refuses INI and binary ones. The file gets a new data key. `set` refuses a file that isn't encrypted for exactly its group's members; run `klavo sync` first. A file in a group's paths that isn't encrypted at all is refused by `set`, `edit`, `run` and `sync` alike: its values may already be in git history, so change them, remove the file, and recreate the values with `klavo set`. It also refuses a key whose value the group's encryption rules would leave unencrypted, for example a name ending in `_unencrypted`, and tells you to use another name. Comments are never turned into plain text.

`<file>` is relative to the directory you run the command in.

Approvals: 1.

## `klavo edit`

```text
klavo edit <file>
```

Decrypts the file to a temporary copy, opens your editor, and encrypts it again when you close the editor, with a new data key. A file that doesn't exist yet is created, encrypted for the members of the group whose patterns cover it. Like `set`, refuses a file that needs a sync. `edit` handles YAML, JSON, dotenv and INI files; it refuses a binary file and suggests `sops edit` instead. Klavo finds `sops` before it opens the editor. `<file>` is relative to the directory you run the command in.

The editor is `$VISUAL`, else `$EDITOR`, else `vi` (`notepad` on Windows). A value with arguments, such as `code -w`, works.

- The temporary copy lives in a private directory only you can read. It's overwritten and deleted on every way out: saving, an error, Ctrl-C, or a closed terminal.
- When the editor is vim or neovim (a `vi` that links to vim counts), Klavo starts it with `-n -i NONE` and turns off undo and backup files, so it keeps no swap, viminfo, undo or backup copy of the text. A neovim plugin that turns undo files back on after startup can still write undo history: check your config.
- Any other editor, including a `vi` that isn't vim, gets none of these protections, and may keep copies. VS Code's Local History keeps every file you save, so turn it off for the temporary folder, or use another editor.
- A copy left behind by a crash is removed by a later `klavo` command once it's more than a day old. Only files and folders Klavo itself made, with names that start `klavo-`, are removed, and only your own, never links or files with other links to them. So an `edit` left open for more than a day may have its temporary file removed by another `klavo` command: save within a day.
- When you save a new file, Klavo says who it is encrypted for.
- When you save a Kubernetes Secret in a group whose rules encrypt every value, `kind` and `metadata` too, Klavo suggests `klavo group edit <group> --kubernetes` (`set` does the same). `edit` refuses to save when the group's encryption rules would leave every value of the file in plain text, and tells you to check the rule in `.sops.yaml`. After saving, Klavo also names the keys you added or changed that the group's rules store in plain text (a key that was already plain and is unchanged isn't named); check the rules if that isn't what you meant.
- If you change nothing, nothing is written.
- If the text no longer parses, Klavo asks whether to edit again; if you say no, the change is discarded.
- If the file changed on disk since Klavo opened it, for example after a `git pull`, Klavo refuses to save and asks you to run `klavo edit` again, so nobody's change is overwritten.
- If the terminal goes away or Klavo is terminated while you edit, Klavo wipes the copy and exits with 129 or 143.

Approvals: 1.

## `klavo run`

```text
klavo run [-g <group>]… -- <command> [<args>…]
```

Runs a command with the secrets you can read as environment variables, and those in your personal folder. `-g` (`--group`) narrows the groups, repeated or comma-separated; your personal folder is always read. Ctrl-C and Ctrl-\ go to the command, and `klavo run` exits with the command's exit code (128 plus the signal number if a signal ended it, on Unix). See [Running your app](run.md).

Approvals: 1.

## `klavo key`

```text
klavo key list
klavo key check
klavo key show
```

`list` shows the Ed25519 keys in every agent Klavo found, and whom each belongs to in `.sops.yaml`. `check` signs twice and compares, to confirm your password manager can hold an age key (approvals: 2). `show` prints your age public key (approvals: 1); it needs your entry in this repository, because your age key here depends on your salt.

## `klavo completions`

```text
klavo completions <shell>
```

Prints shell completions for `bash`, `zsh`, `fish`, `elvish` or `powershell`. For example, for zsh:

```sh
klavo completions zsh > "${fpath[1]}/_klavo"
```

## The `sops` download

The first command that actually needs `sops` downloads the pinned release, `sops` 3.13.3 (about 50 MB), into `~/.klavo/sops/3.13.3/` (`%USERPROFILE%\.klavo\sops\3.13.3\` on Windows) and checks its SHA-256 against the value pinned in Klavo. The command prints one line first: `Downloading sops 3.13.3 for Klavo (one time, N MB)…`. A `sops` of your own, set with `KLAVO_SOPS`, must be 3.13.2 or newer.

Commands that need no decryption or encryption never download: `status`, the access changes, and `sync` with nothing to do. `edit` finds `sops` before it opens the editor, and `set`, `edit` and `run` find it before they ask for your key's approval. If the download fails, the error names the release file's URL and its SHA-256. To install it without network access, download that file into a folder and run the command again with `KLAVO_SOPS_MIRROR` set to the folder's full path: Klavo checks the file's SHA-256 and installs a copy of it.

## Environment variables

| Variable | Used for |
|---|---|
| `KLAVO_AGE_KEY` | An `AGE-SECRET-KEY-1…` line to use instead of a password manager, for machines. When it's set, Klavo uses only that key and asks no SSH agent. |
| `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE` | Extra keys to decrypt with, next to the key from your password manager, for compatibility with `sops`. Without an SSH agent, they stand in for you as a machine key does. |
| `KLAVO_HOME` | The folder Klavo keeps its downloads in, instead of `~/.klavo` (`%USERPROFILE%\.klavo` on Windows). Use a folder only you can write to: in a shared one, another user could swap the `sops` program between Klavo's check and its use. |
| `KLAVO_SOPS` | The full path of your own `sops`, version 3.13.2 or newer. Klavo uses it and never downloads one. A relative path or a bare name is refused. Point it at the real binary, not at a version manager's shim (asdf, mise): Klavo runs `sops` with a cleared environment, in which such a shim fails. |
| `KLAVO_SOPS_MIRROR` | Where to get `sops` instead of GitHub's releases: a base URL (Klavo fetches `<URL>/v3.13.3/<file>`), or the full path of a folder that holds the release file under its own name, such as `sops-v3.13.3.linux.amd64`. Either way the file is checked against the SHA-256 pinned in Klavo before it's installed. |
| `HTTPS_PROXY`, `ALL_PROXY` | The proxy to download `sops` through. |
| `SSH_AUTH_SOCK` | The first SSH agent Klavo asks. |
| `VISUAL`, `EDITOR` | The editor `klavo edit` opens: `VISUAL` first, then `EDITOR`. |

Klavo removes `KLAVO_AGE_KEY`, `SOPS_AGE_KEY` and `SOPS_AGE_KEY_FILE` from the environment of commands started by `klavo run`.

The `sops` program itself runs with a cleared environment, so `SOPS_*` settings you have are ignored; see [Security](security.md#the-sops-program).
