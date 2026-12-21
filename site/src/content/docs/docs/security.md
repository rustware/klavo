---
title: Security model
description: What Klavo protects, what it relies on, and how to report a problem.
---

This page explains what Klavo protects, what it relies on, and the rules it follows that you can't turn off.

## What Klavo protects

Your secrets are encrypted in your repository by the official `sops` program (AES-256-GCM, one data key per file) and the data key is encrypted with age for each person and machine allowed to read the file. Someone with a copy of your repository but none of those keys learns your file names and the names of your values, not the values themselves.

A person's age key never exists outside memory. It's derived from a signature by their SSH key, which stays in their password manager. Each derivation needs their approval: Touch ID, Windows Hello or a master password. Malware running as you can still ask for a signature, but it can't do it silently.

### What the salt does

Your entry in `.sops.yaml` has a salt, and the salt goes into the message your SSH key signs. So:

- Your age key differs between repositories you onboard separately. A signature of any other message, such as one asked of a forwarded agent for another repository, can't be turned into your age key here.
- Only a signature of the message with this repository's salt can, and that takes your approval like any other.

The salt isn't a guarantee. A `.sops.yaml` can list an entry copied from another repository, with its salt, and that entry gives the same age key there. So a leaked age key can open every repository that lists it, not only one.

The salt isn't a secret either. It sits in `.sops.yaml`, and software running as you can read it. It doesn't stop malware that can ask your password manager to sign. Reviewing changes to `.sops.yaml` is what guards the entries in it: an edit can put an old entry back, or copy one in from elsewhere.

If an age key or an SSH key may have leaked, see [Recovery](recovery.md#a-key-that-may-have-leaked).

### How your age key is derived

- Klavo asks the SSH agent for an Ed25519 signature in OpenSSH's signature format (as `ssh-keygen -Y sign` makes, SHA-512), in the namespace `klavo.dev/age-key`.
- The signed message is `klavo age key v2`, a new line, and your salt exactly as `.sops.yaml` writes it (22 characters of unpadded base64url), with no new line at the end.
- HKDF-SHA256 turns the 64 bytes of the raw Ed25519 signature the agent returns (the one inside the signature blob, not `ssh-keygen`'s armored output) into 32 bytes, with an empty HKDF salt and the info `klavo age key v2`.
- Those 32 bytes are your age X25519 identity (`AGE-SECRET-KEY-1…`). Its public half is the `age1…` key in your entry.

Your [proof](concepts.md#proofs) is a signature of another message, in another namespace:

- The namespace is `klavo.dev/age-binding`, also SHA-512.
- The message is `klavo age key binding v2`, your age key and your salt, each on its own line, with no new line at the end.
- `.sops.yaml` stores it as one line of base64: the signature `ssh-keygen -Y sign` would print, without the armor lines.

## What Klavo trusts

- **Whoever re-encrypts can decrypt.** `klavo sync` needs a key that can already read the files. So only someone who already has access can give it to someone else. For a file in a [personal folder](team.md#personal-secrets), that's its owner alone.
- **A change to `.sops.yaml` is a request until it's merged.** Anyone can open a pull request adding themselves. Nothing happens until a person with access runs `klavo sync`.
- **`sync`'s confirmation is the review.** It lists everyone who gains or loses access, per file, by name and key fingerprint, and needs an explicit `y`. Check the fingerprint with the person before you confirm. It can't tell where a file's content came from: a file copied in from another group or repository looks like any other. Klavo flags files that people gain access to and that may have been copied, but it can't flag one when the only person gaining access is new to the group. The "gains access" block still shows them.
- **Anyone who can push a branch can add secrets to a group's `klavo run`.** A new file in the group's paths, encrypted with the group's public keys (which are in `.sops.yaml`), becomes environment variables in everyone's `run` once it's merged. No private key is needed. Review new key names in secret files like code. Names are plain text in diffs.
- **Klavo keeps recipient keys it doesn't recognise, as plain `sops` does.** A key added to a file or to `.sops.yaml` by hand may be a team's decision, such as a cluster key. Klavo shows them and asks before dropping them. Review changes to `.sops.yaml` and to a file's recipients in pull requests.
- **A person's SSH key vouches for their age key and salt.** `sync` checks every person's [proof](concepts.md#proofs) before it encrypts anything, so the fingerprint you check also covers the age key shown next to it.
- **Klavo runs from your install, not from the repository.** You install it from crates.io, npm or GitHub Releases, so a pull request can't change the code that re-encrypts your files. Keep it that way: run a global install (`npm i -g klavo`, `cargo install klavo` or a release binary). Inside a repository whose `package.json` lists `klavo`, `npx klavo` runs the version that repository pins, which a pull request can change.

## Rules that are always on

- **Klavo never prints a secret value or a private key.** The one exception: `klavo machine add` prints a new machine's private key once. Values you type are hidden.
- **Data keys rotate automatically** whenever someone loses access to a file or its rules change, and every time you `set` or `edit` it. A `sync` that only adds people keeps every value line unchanged.
- **Secrets are never rotated for you.** After someone leaves, Klavo lists what they could read so your team can decide.
- **A file's own settings aren't trusted.** Before writing a file, Klavo checks that the encryption settings stored in it match its group's rule. A file claiming `unencrypted_suffix: _TOKEN` would otherwise store a new `API_TOKEN` in plain text.
- **Text from the repository is cleaned** of control characters before it reaches your terminal: file names, people's names and key comments.
- **Confirmations show everything they confirm,** and only a typed `y` accepts. Pasted input never answers a prompt.
- **`klavo run` refuses dangerous names,** like `PATH` or `LD_PRELOAD`, skips names that aren't plain variable names, and never passes your key to the command. The list is best effort. See [Running your app](run.md#denied-names).
- **Klavo reads no file through a symbolic link,** and refuses two paths that are the same file on disk. A `.sops.yaml` that is a symbolic link is refused too. `klavo status` lists such secret files as *linked or duplicated*.
- **Klavo doesn't trust a `.sops.yaml` edited by hand where it can tell.** `status` names creation rules for a group that were edited by hand, because plain `sops` would encrypt new files differently from them. Klavo writes them again with its next change to `.sops.yaml`.
- **YAML line breaks are read the way `sops` reads them.** Klavo refuses the line breaks `sops` reads and Klavo doesn't (U+0085, U+2028 and U+2029) in `.sops.yaml` and in a file's metadata.

## The `sops` program

Klavo does no encryption of its own: it runs the official `sops` release. That release is pinned by version and SHA-256 inside Klavo. The first command that needs it downloads it from GitHub, once, and checks it against the pinned hash before it is ever run. Klavo checks the installed copy against the pinned hash again each time it uses it. The version, size and folder are in [The `sops` download](commands.md#the-sops-download).

- **`sops` runs in a cleared environment with an empty home folder.** Your `SOPS_*` settings, `~/.config/sops` and the keys in `~/.ssh` are ignored.
- **The key goes only in `SOPS_AGE_KEY`, and only for that one call.** Another program running as you could read it there while `sops` runs. That is the same exposure as your SSH agent socket.
- **`sops` never sees your repository's `.sops.yaml`.** For each call Klavo gives it a config holding exactly the group's recipients and rules.
- **`sops`'s own messages are never shown.** Some of them quote the value they failed on. Klavo says what failed in its own words: which file, what `sops` was asked to do, and its exit status.
- **Klavo checks what `sops` returns** (the recipients and the rules) before it writes anything, and writes the files atomically itself.
- **Files that also list KMS, PGP, Vault, Azure, GCP, HuaweiCloud or an unknown key type are never handed to `sops`.** Klavo reads a file's key list itself, before `sops` sees the file: key names in any letter case, and a key that any copy lists counts, even if another copy is empty. In an INI file only the section named exactly `[sops]` holds keys, and Klavo reads only plain lines: comments, section headers, and `key = value` lines that end on their line. It refuses any INI file with syntax it can't read exactly as `sops` does: a value that may span lines (an unclosed `"""` or backtick, or a line ending in `\`), a quoted key, a line without `=` or `:`, or a `[sops]` header with more on its line.
- **`KLAVO_SOPS` and `KLAVO_SOPS_MIRROR`.** `KLAVO_SOPS=<full path>` makes Klavo use your own `sops` instead. It must be a full path. `KLAVO_SOPS_MIRROR` gets the release from a mirror, or from a folder you downloaded it into; either way the file is checked against the pinned hash before it's installed. See [Environment variables](commands.md#environment-variables).
- **Keep `KLAVO_HOME` private to you.** Klavo checks the installed `sops` and then runs it. In a folder others can write to, another user could swap the program between the check and the use. The default, `~/.klavo`, is yours alone.

## Keep your SSH agent to yourself

> [!WARNING]
> Don't forward your SSH agent (`ssh -A`, or `ForwardAgent yes`) to machines you don't fully control. Anyone with root on that machine can ask your agent to sign while you're connected, and with Klavo a signature is your age key.

Keep your password manager's approval prompt on for the Klavo key. If it lets you approve "for the whole session" or similar, prefer asking every time for this key.

Use a key just for Klavo, as [Getting started](getting-started.md#set-up-a-key-in-your-password-manager) explains, and not to log in anywhere. Agents offer every key they hold to servers you connect to; `IdentitiesOnly yes` in your SSH configuration stops that.

## Reporting a vulnerability

Please report security problems privately through [GitHub's vulnerability reporting](https://github.com/rustware/klavo/security/advisories/new), not in a public issue.
