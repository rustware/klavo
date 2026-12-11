---
title: Working as a team
description: Onboarding by pull request, groups, and removing people.
---

Everything that changes who can read a secret goes through a pull request, so it's reviewed like code. This page shows the common cases.

## Onboarding a teammate in one pull request

Say Ben joins and needs the staging secrets. Ana already has access.

**1. Ben runs `onboard`** in their clone of the repository:

```sh
klavo onboard -g staging
```

Klavo picks Ben's key from their password manager (or asks which one), checks that it signs consistently, adds Ben to the staging group in `.sops.yaml`, commits on a new branch `klavo/onboard-ben`, pushes it, and prints the link to open a pull request. Ben opens it.

At this point the pull request is only a request: the files aren't encrypted for Ben yet.

If Ben's name is already listed, `onboard` replaces that person's keys instead, and says so first. If you aren't that person, don't merge the pull request: close it and run `klavo onboard --name <your name>`.

**2. Ana runs `sync` on Ben's branch:**

```sh
git fetch && git switch klavo/onboard-ben
klavo sync
```

Before changing anything, `sync` shows exactly who gains and who loses access, per group and file, by name and key. Someone who gains access is shown with their SSH key's fingerprint and the age key the files will be encrypted for:

```text
ben (ssh-ed25519 SHA256:x4Tq…9fA → age1qz8…7lw) gains access
  staging  secrets/staging/app.env
           secrets/staging/db.yaml

Re-encrypt 2 files? [y/N]
```

**This confirmation is the security review.** Check that the name and keys are the ones Ben gave you (Ben sees their fingerprint with `klavo key list` and their age key with `klavo key show`), and that the files are the ones Ben should read. Only an explicit `y` continues.

The plan shows more than who gains access. If a group's encryption rules change, it shows them from old to new. It also flags files that people who already read the rest of their group gain access to: such a file may have been copied from another group or repository, so check where it came from. That is information, and `--yes` works as before. Klavo can't flag a file when the only person gaining access is new to the group, so read the `gains access` block too. The plan also names the variables `klavo run` would set that the branch adds or removes, per group, so you can check that they're expected; see [Who can add variables](run.md#who-can-add-variables). A file whose first matching rule in `.sops.yaml` isn't its group's is listed under `Won't re-encrypt these files:`.

`sync` checks every person's [proof](concepts.md#proofs) before it shows anything, and refuses, naming the person, if an entry was edited by hand.

Because Ana is on a branch other than the default one, `sync` commits the re-encrypted files on **that** branch and pushes it. The pull request now holds both the membership change and the re-encrypted files.

**3. Merge the pull request.** Ben can fetch the branch and use the secrets as soon as it's pushed, even before the merge.

If the pull request is abandoned after `sync`, remember that the re-encrypted files were pushed: Ben could fetch them and read the values in them at that time. The files on your default branch were never encrypted for Ben, so there's nothing to re-encrypt, but treat those secrets as read by Ben and decide with your team whether to rotate any.

## Adding someone without their clone: `whoami` and `add`

If the newcomer can't push yet, they run:

```sh
klavo whoami
```

which prints one line, like `ben ssh-ed25519 AAAA… age1… AAECAwQFBgcICQoLDA0ODw U1NIU0lH…`, to send to a teammate. The next to last part is Ben's salt and the last is Ben's proof that their SSH key vouches for their age key and salt. The teammate runs:

```sh
klavo add 'ben ssh-ed25519 AAAA… age1… AAECAwQFBgcICQoLDA0ODw U1NIU0lH…' -g staging
klavo sync
```

`add` checks the proof before it writes anything, so a line that was changed or cut short on the way is refused. It also refuses a name or key that's already listed.

## Groups and membership

```sh
klavo group add production 'secrets/production/**' 'deploy/prod/*.sops.yaml' -m ana -m ben
klavo grant ben production
klavo revoke ben production
klavo group edit production 'secrets/production/**'
klavo group remove production
```

`group add` makes you the first member unless you name others with `-m`. Every change to membership or patterns is a change to `.sops.yaml` on a branch. Files are re-encrypted by the next `klavo sync`, with its confirmation, on that branch or after the merge. `klavo status` shows which files need it.

Klavo refuses to remove the last member of a group, and refuses patterns that overlap another group's.

## Removing someone

```sh
klavo remove ben
klavo sync
```

`remove` takes Ben out of every group and lists every secret Ben could read. `sync` gives each of those files a **new data key**, so Ben's old key can't read the new versions. Klavo recognizes Ben's key from the history of `.sops.yaml`, so `sync` still finds those files after Ben is gone, and its confirmation shows `ben (former member age1…) loses access`.

When someone replaces their key with `klavo onboard`, the confirmation (onboard's, or sync's) shows `ben's previous key (age1…) loses access` instead, and those files get new data keys too.

Ben may still have copies of what they could read before. Klavo doesn't change your secrets for you: use the list to decide, with your team, which passwords and tokens to rotate at the provider.

## Recipients Klavo doesn't know

A file in a group might be encrypted for an age key that isn't a listed person or machine, for example a cluster key someone added by hand. `klavo status` shows such files as "has recipients Klavo doesn't know". `sync` lists those keys and asks `Drop these keys Klavo doesn't know?`. It keeps them unless you answer yes, or pass `--drop-unknown` when running non-interactively; `--yes` alone keeps them.

Usually you want to keep them: make the key a member with `klavo machine add <name> --age <key>`.

Klavo keeps recipient keys it doesn't recognise, as plain `sops` does, so adding one by hand may be your team's decision. It also means anyone can add one in a pull request. Review changes to `.sops.yaml` and to a file's recipients like code.

## `set` and `edit` never change who can read a file

`klavo set` and `klavo edit` only work on files already encrypted for exactly their group's members. If a file isn't, they ask you to run `klavo sync` first, so every change of access goes through `sync`'s confirmation.

Both take file paths relative to the directory you run them in, so `klavo edit app.env` works from inside `secrets/`.
