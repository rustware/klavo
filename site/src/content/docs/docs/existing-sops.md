---
title: Adopting an existing .sops.yaml
description: Start using Klavo in a repository that already uses SOPS, without migrating anything.
---

If your team already uses SOPS, you can start using Klavo without migrating anything. Your existing files and rules keep working as they are.

## What `klavo init` does here

In a repository that already has a `.sops.yaml`, `klavo init`:

- adds Klavo's `klavo:` section, with you as its first person,
- creates no group yet, so Klavo manages no files until you [move some into a group](#moving-files-into-a-group),
- leaves every existing creation rule exactly as it is, in its place.

Add your teammates with `klavo onboard` (each in their own clone) or `klavo add` (from their `klavo whoami` line), not by writing their entries into the `klavo:` section by hand: each entry needs a [proof](concepts.md#proofs) that only that person's password manager can sign.

Rules Klavo didn't generate are **not managed by Klavo**. `klavo status` and the full-screen view list them, and their files, under that name. Klavo never re-encrypts those files or edits those rules.

When you create a group, Klavo writes its generated rules **before** your existing ones. `sops` uses the first rule that matches a file, so files covered by a group follow the group from then on.

## Moving files into a group

To have Klavo manage files an existing rule covers, create a group with the same paths and add the people who should read them:

```sh
klavo group add staging 'secrets/staging/**'
klavo grant ben staging
```

Then re-encrypt with `klavo sync`. Whoever runs it must be able to read the files **today**, and today they're encrypted for your old age keys, not for the key Klavo derives from your password manager. So run this first sync with the age key you used with `sops` until now:

```sh
SOPS_AGE_KEY_FILE=path/to/your/keys.txt klavo sync
```

Klavo decrypts with that key as well as yours, and still asks your password manager who you are. If your old key is in sops's default key file (`~/.config/sops/age/keys.txt`, `~/Library/Application Support/sops/age/keys.txt` on macOS, or `%AppData%\sops\age\keys.txt` on Windows), Klavo finds it without the variable.

From then on the files are encrypted for the group's members, and everyone uses their Klavo key.

Read `sync`'s confirmation carefully: it lists everyone who gains or loses access to each file compared with how it's encrypted today. Your team's old age keys show up as recipients Klavo doesn't know. Drop them once everyone who needs access is a member, or keep one with `klavo machine add <name> --age <key>`, for example a cluster's key.

Once the group covers everything the old rule did, you can delete the old rule from `.sops.yaml`.

## Which files Klavo manages

Klavo only manages files encrypted for age keys. A file whose sops metadata also lists AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault, HuaweiCloud KMS, PGP or any key type Klavo doesn't know stays under its own rules. Klavo never hands such a file to `sops`: it refuses to put it into a group, naming the file, and skips it in `klavo run` with an explanation. Every other file still works.

The same goes for an INI file with a line Klavo can't be sure `sops` reads as Klavo does: a value that may span lines (an unclosed `"""` or backtick, or a line ending in `\`) or a quoted key. Klavo calls it *uses INI syntax Klavo can't check*. Rewrite that line, or manage the file with `sops` directly. `sops` 3.13.0 and 3.13.1 wrote an INI file's key list over several lines, so files they wrote get this message too: run `sops rotate -i <file>` with `sops` 3.13.2 or newer to rewrite one.

Klavo hands every file it manages to the official [`sops` program](commands.md#the-sops-download). `sync` handles every format `sops` does; the table shows what the other commands handle:

| Format | `sync` | `edit` | `set` and `run` |
|---|---|---|---|
| YAML (`.yaml`, `.yml`), JSON (`.json`), dotenv (`.env`) | yes | yes | yes |
| INI (`.ini`) | yes | yes | no |
| Binary: any other file, such as `.key`, `.pem`, `.txt` or `.env.production`, which `sops` stores whole | yes | no: use `sops edit` | no |

`klavo run` skips INI and binary files with a note, and `klavo set` refuses them, because they have no named values to read or change. A group's patterns may cover INI and binary files, and `klavo sync` re-keys them like any other file: it adds and removes recipients and gives the file a new data key when someone loses access.

One thing `sync` won't do for INI files is change their encryption rules. If an INI file's rules differ from its group's, `sync` skips it and exits with 1, because Klavo can't check what the new rules would expose. Re-encrypt it with `sops` by hand, or move it out of the group's paths. Binary files have no such rules: `sops` encrypts them whole.

Klavo refuses symbolic links: it reads no file, and no `.sops.yaml`, through a link. It also refuses two paths that are the same file on disk. `klavo status` shows such files as *linked or duplicated*. Put the file itself in the repository, once.

If you edit the creation rules Klavo wrote for a group by hand, `klavo status` says so: plain `sops` would then encrypt new files differently from the group. Klavo writes the rules again with its next change to `.sops.yaml`. Keep your own rules as separate entries, as above.

## Your own settings stay yours

Klavo honours the encryption settings in your existing rules and files, such as `encrypted_regex` or `unencrypted_suffix`, and writes files the same way `sops` does, so switching between the two doesn't produce noisy diffs. A group's generated rules keep the settings you add to them by hand. For the common case of Kubernetes Secrets there's a flag instead: `klavo group edit <group> --kubernetes` (see [Kubernetes Secrets](team.md#kubernetes-secrets)). Before changing a file, Klavo checks that the settings written in that file match its rule and refuses otherwise.
