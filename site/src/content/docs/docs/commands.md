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

## Commands that change access

`init`, `onboard`, `add`, `remove`, `grant`, `revoke`, `group`, `machine add` and `sync` change who can read what. Each of them:

1. refuses to start if the files it would touch have unrelated changes,
2. creates a branch `klavo/<action>-<name>` and commits (except `sync` on a branch that isn't the default one, which commits there),
3. pushes and prints a link to open a pull request.

`--no-commit` skips steps 2 and 3 and leaves the changes in your working tree.

## `klavo init`

```text
klavo init [--no-commit]
```

Sets up a repository: a `.sops.yaml` with a group named `default` covering `secrets/**`, you as its member, and a short `secrets/README.md` for your teammates. In a repository that already has a `.sops.yaml`, adopts it instead; see [Adopting an existing `.sops.yaml`](existing-sops.md).

Approvals: 2.

## `klavo onboard`

```text
klavo onboard [-g <group>]… [--name <name>] [--key <fingerprint>] [--no-commit]
```

Adds you to `.sops.yaml`, or replaces your key if you're already listed. Picks your key from your password manager (`--key` chooses one by fingerprint), checks that it signs consistently, and adds you to the groups given with `-g`. `--name` sets the name your team sees you by.

Approvals: 2. See [Working as a team](team.md#onboarding-a-teammate-in-one-pull-request).

## `klavo whoami`

```text
klavo whoami
```

Prints one line with your name, SSH public key and age public key, for a teammate to pass to `klavo add`. Contains no secret.

Approvals: 1.

## `klavo add`

```text
klavo add '<whoami line>' [-g <group>]… [--no-commit]
```

Adds a person from their `whoami` line. Refuses a name or key that's already listed.

Approvals: 0.

## `klavo remove`

```text
klavo remove <name> [--no-commit]
```

Removes a person or machine from every group and from `.sops.yaml`, and lists every secret they could read so your team can decide what to rotate. Run `klavo sync` afterwards to re-encrypt those files with new data keys.

Approvals: 0.

## `klavo grant` and `klavo revoke`

```text
klavo grant <name> <group> [--no-commit]
klavo revoke <name> <group> [--no-commit]
```

Adds a person or machine to a group, or takes them out of it. Files are re-encrypted by the next `klavo sync`. Refuses to remove the last member of a group.

Approvals: 0.

## `klavo group`

```text
klavo group add <name> <glob>… [--no-commit]
klavo group edit <name> <glob>… [--no-commit]
klavo group remove <name> [--no-commit]
```

`add` creates a group covering the given patterns, with you as its first member. `edit` replaces a group's patterns. `remove` deletes a group.

Patterns are globs relative to the repository root, such as `secrets/staging/**` or `deploy/prod/*.sops.yaml`. Klavo refuses patterns that overlap another group's, naming the files that would match both, and patterns that match a file encrypted with something other than age (KMS, PGP, …).

Approvals: 0.

## `klavo machine add`

```text
klavo machine add <name> [-g <group>]… [--age <age1…>] [--no-commit]
```

Adds a machine. Without `--age`, Klavo generates a new age key and prints its private half **once**, with how to store it in CI. With `--age`, it adds an existing public key, such as a cluster's. See [Machines and CI](ci.md).

Approvals: 0.

## `klavo sync`

```text
klavo sync [--yes] [--drop-unknown] [--no-commit]
```

Re-encrypts every file whose recipients differ from its group's members. Before changing anything it shows who gains and who loses access, per group and file, by name and key fingerprint, and continues only on an explicit `y`. `--yes` accepts without asking, for scripts.

A file someone loses access to gets a new data key. Recipients Klavo doesn't know are listed and only dropped after you confirm, or with `--drop-unknown`.

`sync` uses `.sops.yaml` as it is in your working tree, so it can run on someone's onboarding branch. On a branch other than the default one it commits on that branch and pushes it to its upstream; on the default branch it creates a new branch.

Approvals: 1.

## `klavo status`

```text
klavo status
```

Shows who you are, the groups with their members, the machines, and every secret file with its state: *up to date*, *needs sync*, *has recipients Klavo doesn't know*, *not managed by Klavo*, or *no group*.

Exits with a non-zero code when any file needs a sync, so you can use it as a CI check.

Approvals: 0.

## `klavo set`

```text
klavo set <file> <name>
```

Sets one value. In a terminal you type it, hidden; otherwise it's read from standard input:

```sh
printf %s "$TOKEN" | klavo set secrets/app.env API_TOKEN
```

The file gets a new data key. `set` refuses a file that isn't encrypted for exactly its group's members; run `klavo sync` first.

Approvals: 1.

## `klavo edit`

```text
klavo edit <file>
```

Decrypts the file to a temporary copy, opens `$EDITOR`, and encrypts it again when you close the editor, with a new data key. A file that doesn't exist yet is created, encrypted for the members of the group whose patterns cover it. Like `set`, refuses a file that needs a sync.

Approvals: 1.

## `klavo run`

```text
klavo run [-g <group>]… -- <command> [<args>…]
```

Runs a command with the secrets you can read as environment variables. `-g` narrows it to some groups, repeated or comma-separated. See [Running your app](run.md).

Approvals: 1.

## `klavo key`

```text
klavo key list
klavo key check
klavo key show
```

`list` shows the Ed25519 keys in every agent Klavo found, and whom each belongs to in `.sops.yaml`. `check` signs twice and compares, to confirm your password manager can hold an age key (approvals: 2). `show` prints your age public key (approvals: 1).

## `klavo completions`

```text
klavo completions <shell>
```

Prints shell completions for `bash`, `zsh`, `fish`, `elvish` or `powershell`. For example, for zsh:

```sh
klavo completions zsh > "${fpath[1]}/_klavo"
```

## Environment variables

| Variable | Used for |
|---|---|
| `KLAVO_AGE_KEY` | An `AGE-SECRET-KEY-1…` line to use instead of a password manager, for machines. |
| `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE` | Read too, for compatibility with `sops`. |
| `SSH_AUTH_SOCK` | The first SSH agent Klavo asks. |
| `EDITOR` | The editor `klavo edit` opens. |

Klavo removes `KLAVO_AGE_KEY` and `SOPS_AGE_KEY` from the environment of commands started by `klavo run`.
