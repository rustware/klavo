---
title: Getting started
description: Install Klavo, set up a key, and encrypt your first secret in about five minutes.
---

This page takes you from nothing to an encrypted secret your app can use. It takes about five minutes.

## Install

Pick one:

```sh
npm i -g @klavo/cli   # or run it once with: npx @klavo/cli
cargo install klavo   # builds from source
```

Binaries for macOS, Linux and Windows are also on [GitHub Releases](https://github.com/rustware/klavo/releases). Each release has a `SHA256SUMS` file, and a record of the build that made each archive, which the GitHub CLI checks:

```sh
gh attestation verify <the archive you downloaded> --repo rustware/klavo
```

The macOS binaries aren't notarized by Apple yet, so macOS refuses to open one that a browser downloaded. Removing the mark the browser left lets it run:

```sh
xattr -d com.apple.quarantine ./klavo
```

Installing with npm or cargo doesn't need this.

Klavo is a single program: you don't need to install `sops` or `age`. The first command that needs `sops` downloads the official release once, checks it against a hash built into Klavo, and keeps it in `~/.klavo/sops/` (see [The `sops` download](commands.md#the-sops-download)).

## Set up a key in your password manager

Klavo doesn't store a key on your disk. Instead, your password manager holds an SSH key, and Klavo asks it to sign a message that includes a random salt stored in `.sops.yaml`. Your encryption key is calculated from that signature each time and only kept in memory. Your password manager asks you to approve every signature, with Touch ID, Windows Hello or your master password.

Create a **new Ed25519 SSH key just for Klavo**:

- **1Password:** create an *SSH Key* item of type Ed25519 and turn on 1Password's SSH agent in its developer settings.
- **Bitwarden:** create an *SSH key* item and turn on the SSH agent in the desktop app's settings.
- **OpenSSH:** run `ssh-keygen -t ed25519 -f ~/.ssh/klavo` and `ssh-add ~/.ssh/klavo`. This keeps a key file on disk, protected by its passphrase; a password manager is the better choice.

Why a separate key? Your encryption key is derived from it, so replacing it means being onboarded again, and a key that logs you in nowhere has fewer reasons to be replaced or shared. SSH agents offer every key they hold to servers you connect to; if you don't want this one offered, set `IdentitiesOnly yes` in your SSH configuration.

Klavo finds the key on its own: it looks at `SSH_AUTH_SOCK` and at the usual places 1Password and Bitwarden put their agents. Run `klavo key list` to see what it found.

## Set up your repository

In the root of your repository:

```sh
klavo init
```

In a repository without a `.sops.yaml`, this creates:

- `.sops.yaml`, with a group named `default` that covers `secrets/**`, and you as its only member.
- `secrets/README.md`, a short note for your teammates on how secrets work in this repo.

Klavo asks your password manager for approval three times: once to derive your key, once to check that your password manager signs the same way every time, and once to sign the proof that your SSH key vouches for your age key and salt (see [Proofs](concepts.md#proofs)).

Like every command that changes who can read what, `init` creates a branch, commits, pushes it, and prints a link to open a pull request. Merge it. (If you'd rather commit yourself, add `--no-commit`.)

Not using git? Run `klavo init` in the folder that should hold your secrets. Klavo works the same there, but commits nothing; see [Without git](concepts.md#without-git).

Already using SOPS? `init` adopts your existing `.sops.yaml` instead; see [Adopting an existing `.sops.yaml`](existing-sops.md).

## Add a secret

Create a file and edit it in your editor:

```sh
klavo edit secrets/app.env
```

Klavo opens your editor (`$VISUAL`, else `$EDITOR`) on a temporary decrypted copy. Write your values:

```sh
DATABASE_URL=postgres://app:s3cret@db.internal/app
STRIPE_KEY=sk_test_123
```

When you close the editor, Klavo encrypts the file for every member of its group and deletes the temporary copy. To set one value without an editor, use `klavo set` and type the value (it isn't shown) or pipe it in:

```sh
klavo set secrets/app.env SENTRY_DSN
```

Commit the encrypted file like any other. It's a standard SOPS file: keys stay readable, values look like `ENC[AES256_GCM,data:…]`.

## Run your app

```sh
klavo run -- npm run dev
```

Klavo asks for one approval, decrypts the secrets you can read, and starts your command with them as environment variables. Nothing is written to disk. See [Running your app](run.md) for the details.

## See it all at once

```sh
klavo
```

`klavo` alone opens the full-screen view: the people, the groups and every secret file, with a key for each command.

## Next

- Invite your team: [Working as a team](team.md).
- Give CI its own key: [Machines and CI](ci.md).
