# Adopting an existing `.sops.yaml`

If your team already uses SOPS, you can start using Klavo without migrating anything. Your existing files and rules keep working as they are.

## What `klavo init` does here

In a repository that already has a `.sops.yaml`, `klavo init`:

- adds Klavo's `klavo:` section, with you as its first person,
- leaves every existing creation rule exactly as it is, in its place.

Rules Klavo didn't generate are **not managed by Klavo**. `klavo status` and the full-screen view list them, and their files, under that name. Klavo never re-encrypts those files or edits those rules.

When you create a group, Klavo writes its generated rules **before** your existing ones. `sops` uses the first rule that matches a file, so files covered by a group follow the group from then on.

## Moving files into a group

To have Klavo manage files an existing rule covers, create a group with the same paths and sync:

```sh
klavo group add staging 'secrets/staging/**'
klavo grant ben staging
klavo sync
```

Read `sync`'s confirmation carefully: it lists everyone who gains or loses access to each file compared with how it's encrypted today. A file encrypted for an age key that isn't a person or machine in `.sops.yaml` shows that key as a recipient Klavo doesn't know; add it with `klavo machine add <name> --age <key>` if it should keep access.

Once the group covers everything the old rule did, you can delete the old rule from `.sops.yaml`.

## Files Klavo can't manage

Klavo 0.1 reads and writes files encrypted for age keys only. Files whose rule or metadata uses AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault, PGP, or several key groups stay under their own rules. Klavo refuses to put them into a group, naming the file, and skips them in `klavo run` with an explanation; every other file still works.

Version 0.2 will hand such files to the `sops` program when it's installed, so you can run and edit them through Klavo too.

## Your own settings stay yours

Klavo honours the encryption settings in your existing rules and files, such as `encrypted_regex` or `unencrypted_suffix`, and writes files the same way `sops` does, so switching between the two doesn't produce noisy diffs. Before changing a file, Klavo checks that the settings written in that file match its rule and refuses otherwise.
