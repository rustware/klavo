---
title: Security model
description: What Klavo protects, what it relies on, and how to report a problem.
---

This page explains what Klavo protects, what it relies on, and the rules it follows that you can't turn off.

## What Klavo protects

Your secrets are encrypted in your repository by the official `sops` program (AES-256-GCM, one data key per file) and the data key is encrypted with age for each person and machine allowed to read the file. Someone with a copy of your repository but none of those keys learns your file names and the names of your values, not the values themselves.

A person's age key never exists outside memory. It's derived from a signature by their SSH key, which stays in their password manager. Each derivation needs their approval: Touch ID, Windows Hello or a master password. Malware running as you can still ask for a signature, but it can't do it silently.

Each entry in `.sops.yaml` has a salt that goes into the signed message, so your age key is specific to one repository. A signature of any other message (one asked of a forwarded agent for another repository, say) can't be turned into your age key here; only a signature of the message with this repository's salt can, and that takes your approval like any other. A leaked age key opens only the repositories whose `.sops.yaml` lists it. The salt isn't a secret, though: it sits in `.sops.yaml`, and software running as you can read it. It narrows what a leak gives away; it doesn't stop malware that can ask your password manager to sign. If an age key may have leaked, run `klavo onboard --new-key` for a new salt and a new age key: it re-encrypts the files your current age key reads for the new one, in the same commit, after you confirm who gains and loses access. It uses your current age key only to decrypt, and only if the salt in your entry gives the age key listed with it. Reviewing changes to `.sops.yaml` is still what guards the entries in it: an edit can put an old entry back.

## What Klavo trusts

- **Whoever re-encrypts can decrypt.** `klavo sync` needs a key that can already read the files. So only someone who already has access can give it to someone else.
- **A change to `.sops.yaml` is a request until it's merged.** Anyone can open a pull request adding themselves. Nothing happens until a person with access runs `klavo sync`.
- **`sync`'s confirmation is the review.** It lists everyone who gains or loses access, per file, by name and key fingerprint, and needs an explicit `y`. Check the fingerprint with the person before you confirm.
- **A person's SSH key vouches for their age key and salt.** Every person's entry in `.sops.yaml` carries a proof: their SSH key's signature of their age key and their salt. `sync` checks every proof before it encrypts anything, so a hand edit that swaps someone's age key or salt, or lists someone's real SSH key with another age key, is refused. The fingerprint you check therefore also covers the age key shown next to it.
- **Klavo runs from your install, not from the repository.** You install it from crates.io, npm or GitHub Releases, so a pull request can't change the code that re-encrypts your files. Keep it that way: run a global install (`npm i -g klavo`, `cargo install klavo` or a release binary). Inside a repository whose `package.json` lists `klavo`, `npx klavo` runs the version that repository pins, which a pull request can change.

## Rules that are always on

- **Klavo never prints a secret value or a private key.** The two exceptions: `klavo machine add` prints a new machine's private key once, and `klavo key show` prints your *public* key. Values you type are hidden.
- **Data keys rotate automatically** whenever someone loses access to a file or its rules change, and every time you `set` or `edit` it. A `sync` that only adds people keeps every value line unchanged.
- **Secrets are never rotated for you.** After someone leaves, Klavo lists what they could read so your team can decide.
- **A file's own settings aren't trusted.** Before writing a file, Klavo checks that the encryption settings stored in it match its group's rule. A file claiming `unencrypted_suffix: _TOKEN` would otherwise store a new `API_TOKEN` in plain text.
- **Text from the repository is cleaned** of control characters before it reaches your terminal: file names, people's names and key comments.
- **Confirmations show everything they confirm,** and only a typed `y` accepts. Pasted input never answers a prompt.
- **`klavo run` refuses dangerous names,** like `PATH` or `LD_PRELOAD`, and never passes your key to the command. See [Running your app](run.md#denied-names).

## The `sops` program

Klavo does no encryption of its own: it runs the official `sops` release. That release is pinned by version and SHA-256 inside Klavo. The first command that needs it downloads it from GitHub, once, into `~/.klavo/sops/<version>/` (`%USERPROFILE%\.klavo\sops\<version>\` on Windows), and checks it against the pinned hash before it is ever run.

- **`sops` runs in a cleared environment with an empty home folder.** Your `SOPS_*` settings, `~/.config/sops` and the keys in `~/.ssh` are ignored.
- **The key goes only in `SOPS_AGE_KEY`, and only for that one call.** Another program running as you could read it there while `sops` runs. That is the same exposure as your SSH agent socket.
- **`sops` never sees your repository's `.sops.yaml`.** For each call Klavo gives it a config holding exactly the group's recipients and rules.
- **`sops`'s own messages are never shown.** Some of them quote the value they failed on. Klavo says what failed in its own words: which file, what `sops` was asked to do, and its exit status.
- **Klavo checks what `sops` returns** (the recipients and the rules) before it writes anything, and writes the files atomically itself.
- **Files that also list KMS, PGP, Vault, Azure, GCP, HuaweiCloud or an unknown key type are never handed to `sops`.** Klavo reads a file's key list itself, before `sops` sees the file: key names in any letter case, and a key that any copy lists counts, even if another copy is empty. In an INI file only the section named exactly `[sops]` holds keys, and Klavo reads only plain lines: comments, section headers, and `key = value` lines that end on their line. It refuses any INI file with syntax it can't read exactly as `sops` does: a value that may span lines (an unclosed `"""` or backtick, or a line ending in `\`), a quoted key, a line without `=` or `:`, or a `[sops]` header with more on its line.
- **`KLAVO_SOPS` and `KLAVO_SOPS_MIRROR`.** `KLAVO_SOPS=<path>` makes Klavo use your own `sops` (3.13.2 or newer) instead. `KLAVO_SOPS_MIRROR` gets the release from a mirror, or from a folder you downloaded it into; either way the file is checked against the pinned hash before it's installed. See [Environment variables](commands.md#environment-variables).

## Keep your SSH agent to yourself

> [!WARNING]
> Don't forward your SSH agent (`ssh -A`, or `ForwardAgent yes`) to machines you don't fully control. Anyone with root on that machine can ask your agent to sign while you're connected, and with Klavo a signature is your age key.

Keep your password manager's approval prompt on for the Klavo key. If it lets you approve "for the whole session" or similar, prefer asking every time for this key.

Use a key just for Klavo, as [Getting started](getting-started.md#set-up-a-key-in-your-password-manager) explains, and not to log in anywhere. Agents offer every key they hold to servers you connect to; `IdentitiesOnly yes` in your SSH configuration stops that.

## Reporting a vulnerability

Please report security problems privately through [GitHub's vulnerability reporting](https://github.com/rustware/klavo/security/advisories/new), not in a public issue.
