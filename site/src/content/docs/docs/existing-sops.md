---
title: Adopting an existing .sops.yaml
description: Start using Klavo in a repository that already uses SOPS, without migrating anything.
---

If your team already uses SOPS, you can start using Klavo without migrating anything. Your existing files and rules keep working as they are.

## What `klavo init` does here

In a repository that already has a `.sops.yaml`, `klavo init`:

- adds Klavo's `klavo:` section, with you as its first person,
- leaves every existing creation rule exactly as it is, in its place.

Add your teammates with `klavo onboard` (each in their own clone) or `klavo add` (from their `klavo whoami` line), not by writing their entries into the `klavo:` section by hand. Each person's entry carries a proof that only their password manager can sign, and `klavo sync` refuses to encrypt for anyone while an entry lacks a valid one.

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

Klavo decrypts with that key as well as yours, and still asks your password manager who you are. If your old key is in sops's default key file (`~/.config/sops/age/keys.txt`, or `~/Library/Application Support/sops/age/keys.txt` on macOS), Klavo finds it without the variable.

From then on the files are encrypted for the group's members, and everyone uses their Klavo key.

Read `sync`'s confirmation carefully: it lists everyone who gains or loses access to each file compared with how it's encrypted today. Your team's old age keys show up as recipients Klavo doesn't know. Drop them once everyone who needs access is a member, or keep one with `klavo machine add <name> --age <key>`, for example a cluster's key.

Once the group covers everything the old rule did, you can delete the old rule from `.sops.yaml`.

## Files Klavo can't manage

Klavo 0.1 reads and writes files encrypted for age keys only. Files whose rule or metadata uses AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault, PGP, or several key groups stay under their own rules. Klavo refuses to put them into a group, naming the file, and skips them in `klavo run` with an explanation; every other file still works.

Klavo 0.1 also reads and writes only YAML (`.yaml`, `.yml`), JSON (`.json`) and dotenv (`.env`) files. sops stores `.ini` files as INI, and any other file, such as `.key`, `.pem`, `.txt` or `.env.production`, whole, in its "binary" format. Klavo recognises such files in a group's paths: `klavo status` lists them as *uses a format Klavo 0.1 can't re-encrypt* and exits with 3, `klavo remove` lists them among the files the person could read, `klavo run` skips them with a note, and `klavo group add` and `klavo group edit` refuse patterns that would take them in. `klavo sync` leaves them alone and exits with 1. Re-encrypt each one yourself when its group changes: `.sops.yaml` already lists the group's members, so `sops updatekeys <file>` gives the file their keys, and `sops rotate -i <file>` gives it a new data key after someone lost access. Or convert it to YAML, JSON or dotenv, and Klavo manages it like any other file.

Version 0.2 will hand such files to the `sops` program when it's installed, so you can run and edit them through Klavo too.

## Your own settings stay yours

Klavo honours the encryption settings in your existing rules and files, such as `encrypted_regex` or `unencrypted_suffix`, and writes files the same way `sops` does, so switching between the two doesn't produce noisy diffs. Before changing a file, Klavo checks that the settings written in that file match its rule and refuses otherwise.
