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

## Personal secrets

Some secrets belong to one person: a client certificate that identifies them to a server, their own API token, a VPN profile. **Personal folders** give every person and every machine a folder of their own, encrypted for them alone. There is nothing to grant: nobody can read anybody else's folder, so they aren't groups. Turn them on once for the repository:

```sh
klavo personal 'secrets/personal/{name}/**'
```

Klavo writes one creation rule per person and machine, with `{name}` replaced by their name, so `secrets/personal/ana/**` is encrypted for Ana's key only and `secrets/personal/ci/**` for the machine `ci`. Plain `sops` follows the same rules. Someone added later gets their folder with the same change to `.sops.yaml` that adds them.

```sh
klavo set secrets/personal/ana/client.yaml CLIENT_CERT < ana.pem
klavo run -- ./connect.sh        # Ana gets her CLIENT_CERT, Ben gets his
```

- A folder only exists once it holds a file, because git keeps no empty folders. Nobody has to create theirs: `klavo set` and `klavo edit` create it with the first file.
- `klavo run` always reads your own folder, with or without `-g`, and never anyone else's. Everyone's files can use the same variable names, and each person gets their own values.
- Anyone can create a file in someone else's folder, for example to hand a new teammate their certificate. It's encrypted for that person alone, so whoever created it can't read it back. `klavo set` and `klavo edit` say whom a new file is encrypted for. A folder for a name that is neither a person nor a machine belongs to nobody, and `set` and `edit` refuse to create files there.
- `klavo remove ana` lists Ana's personal files with the rest of what she could read. Delete them, and revoke the certificate at the server.
- Only the owner can re-encrypt their files, as with any file: `sync` needs a key that can read it. A change to `.sops.yaml` that would give someone else access shows up in the owner's `sync` confirmation, like any other access change.

`klavo personal` with other patterns replaces them, and `klavo personal --off` turns personal folders off. Klavo refuses `--off` while any personal file exists, because those files would be left without a rule: move or delete them first.

`{name}` must make up the start of a part of the path, followed by `/`, `.` or nothing, with no `*`, `?` or `**` before it: `secrets/personal/{name}/**` and `certs/{name}.pem` work, `**/{name}/cert.pem` doesn't. That keeps each person's files apart, because names can't contain `.` or `/`. Groups can't use `{name}`. When Klavo checks that groups and personal folders don't overlap, `{name}` stands for any name, so a group can't take `secrets/personal/shared/**` even if nobody is called `shared`.

Everyone on the team needs a Klavo with personal folders. While they are on, Klavo writes `version: 2` in its section of `.sops.yaml`. Klavo 0.1 refuses that version and says to update Klavo, so it can't change rules it doesn't understand. Without personal folders the section stays at version 1.

## Kubernetes Secrets

By default `sops` encrypts every value in a file. In a Kubernetes Secret that includes `apiVersion`, `kind` and `metadata`, which tools that read Secrets before decrypting them, such as Flux's kustomize-controller and KSOPS, can't use. With `--kubernetes`, a group's rules encrypt only `data` and `stringData`:

```sh
klavo group add k8s 'deploy/**' --kubernetes
klavo group edit k8s --kubernetes      # an existing group
klavo group edit k8s --no-kubernetes   # back to encrypting every value
```

This writes `encrypted_regex: "^(data|stringData)$"` into the group's generated creation rules, which is what Flux's documentation asks for. `klavo status` lists the group with `Kubernetes: only data and stringData are encrypted`. Klavo keeps the rule through every later change to the group. Older Klavo versions keep it too.

Files already in the group are re-encrypted with the new rules by the next `klavo sync`, which shows the change as ``Encryption rules change from `…` to `…` ``. `sync` normally refuses a rule change that leaves a value unencrypted that was encrypted before. For a Kubernetes Secret (`kind: Secret`) moving to these rules, it lets `apiVersion`, `kind`, `metadata`, `type` and `immutable` become plain text, because that's the point of the change. Any other value outside `data` and `stringData`, and any comment the new rules would leave in plain text, still stops it. Move it into `stringData`, or remove the comment.

In a group with these rules, `klavo set` only writes into Kubernetes Secrets, under `stringData`. Create a new Secret with `klavo edit`. When you save a Kubernetes Secret in a group that encrypts every value, `set` and `edit` suggest `--kubernetes`.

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
