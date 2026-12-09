---
title: Security model
description: What Klavo protects, what it relies on, and how to report a problem.
---

This page explains what Klavo protects, what it relies on, and the rules it follows that you can't turn off.

## What Klavo protects

Your secrets are encrypted in your repository with SOPS (AES-256-GCM, one data key per file) and the data key is encrypted with age for each person and machine allowed to read the file. Someone with a copy of your repository but none of those keys learns your file names and the names of your values, not the values themselves.

A person's age key never exists outside memory. It's derived from a signature by their SSH key, which stays in their password manager. Each derivation needs their approval: Touch ID, Windows Hello or a master password. Malware running as you can still ask for a signature, but it can't do it silently.

## What Klavo trusts

- **Whoever re-encrypts can decrypt.** `klavo sync` needs a key that can already read the files. So only someone who already has access can give it to someone else.
- **A change to `.sops.yaml` is a request until it's merged.** Anyone can open a pull request adding themselves. Nothing happens until a person with access runs `klavo sync`.
- **`sync`'s confirmation is the review.** It lists everyone who gains or loses access, per file, by name and key fingerprint, and needs an explicit `y`. Check the fingerprint with the person before you confirm.
- **A person's SSH key vouches for their age key.** Every person's entry in `.sops.yaml` carries a proof: their SSH key's signature of their age key. `sync` checks every proof before it encrypts anything, so a hand edit that swaps someone's age key, or lists someone's real SSH key with another age key, is refused. The fingerprint you check therefore also covers the age key shown next to it.
- **Klavo runs from your install, not from the repository.** You install it from crates.io, npm or GitHub Releases, so a pull request can't change the code that re-encrypts your files. Keep it that way: run a global install (`npm i -g klavo`, `cargo install klavo` or a release binary). Inside a repository whose `package.json` lists `klavo`, `npx klavo` runs the version that repository pins, which a pull request can change.

## Rules that are always on

- **Klavo never prints a secret value or a private key.** The two exceptions: `klavo machine add` prints a new machine's private key once, and `klavo key show` prints your *public* key. Values you type are hidden.
- **Data keys rotate automatically** whenever someone loses access to a file, and every time you `set` or `edit` it.
- **Secrets are never rotated for you.** After someone leaves, Klavo lists what they could read so your team can decide.
- **A file's own settings aren't trusted.** Before writing a file, Klavo checks that the encryption settings stored in it match its group's rule. A file claiming `unencrypted_suffix: _TOKEN` would otherwise store a new `API_TOKEN` in plain text.
- **Text from the repository is cleaned** of control characters before it reaches your terminal: file names, people's names, key comments and `sops`'s messages.
- **Confirmations show everything they confirm,** and only a typed `y` accepts. Pasted input never answers a prompt.
- **`klavo run` refuses dangerous names,** like `PATH` or `LD_PRELOAD`, and never passes your key to the command. See [Running your app](run.md#denied-names).

## Keep your SSH agent to yourself

> [!WARNING]
> Don't forward your SSH agent (`ssh -A`, or `ForwardAgent yes`) to machines you don't fully control. Anyone with root on that machine can ask your agent to sign while you're connected, and with Klavo a signature is your age key.

Keep your password manager's approval prompt on for the Klavo key. If it lets you approve "for the whole session" or similar, prefer asking every time for this key.

Use a key just for Klavo, as [Getting started](getting-started.md#set-up-a-key-in-your-password-manager) explains, and not to log in anywhere. Agents offer every key they hold to servers you connect to; `IdentitiesOnly yes` in your SSH configuration stops that.

## Reporting a vulnerability

Please report security problems privately through [GitHub's vulnerability reporting](https://github.com/rustware/klavo/security/advisories/new), not in a public issue.
