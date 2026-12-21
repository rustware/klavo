---
title: How Klavo works
description: Keys, people, machines, groups, and what lands in your repo.
---

Klavo manages who can decrypt which files in your repository, and makes everyday work with those files easy. This page explains the moving parts.

## Your files stay plain SOPS

Secrets live in your repository as ordinary [SOPS](https://github.com/getsops/sops) files encrypted for [age](https://age-encryption.org) keys. YAML, JSON and dotenv files work with every command; INI and binary files work with some limits (see [which files Klavo manages](existing-sops.md#which-files-klavo-manages)). Keys and structure stay readable, so diffs and reviews still make sense; only values are encrypted:

```yaml
database:
    host: ENC[AES256_GCM,data:6Vh5mQ==,iv:…,tag:…,type:str]
    password: ENC[AES256_GCM,data:YbM2Lz0k,iv:…,tag:…,type:str]
sops:
    age:
        - recipient: age1…
          enc: |
            -----BEGIN AGE ENCRYPTED FILE-----
            …
```

Klavo does its encryption with the official `sops` program, which it [downloads and checks](commands.md#the-sops-download) the first time it needs it. Anything that understands SOPS keeps working: CI, Flux, mise, Terraform's SOPS provider, and `sops` itself. You can stop using Klavo at any time and keep your files.

Each file has its own random **data key** that encrypts its values. The data key is then encrypted once for each person or machine that may read the file. Changing who can read a file means re-encrypting its data key, which is what `klavo sync` does.

## Your key

Every person has an age key, but nobody has an age key *file*. Instead:

1. Your password manager holds a dedicated Ed25519 SSH key.
2. Klavo asks your password manager's SSH agent to sign a message: `klavo age key v2`, a new line, and your **salt** from `.sops.yaml`, as an OpenSSH signature in the namespace `klavo.dev/age-key`. Your password manager asks you to approve it.
3. Klavo turns the signature into your age key, uses it, and wipes it from memory. The exact steps are in [How your age key is derived](security.md#how-your-age-key-is-derived).

Ed25519 signatures are deterministic: the same key signing the same message always gives the same signature. So the same SSH key gives you the same age key on every computer, through any agent, without anything being stored, as long as the salt is the same. When you onboard, Klavo signs twice and compares the results (`klavo key check`), because an agent that signs differently each time can't hold an age key.

The salt is 16 random bytes that Klavo picks when you set up a repository or onboard, and writes into your entry in `.sops.yaml`. It isn't secret. It makes your age key differ between repositories you onboard separately: the same SSH key gives a different age key with each salt, and a new salt gives you a new age key without a new SSH key. That isn't a guarantee: a `.sops.yaml` can list an entry copied from another repository, which gives the same age key there. See [What the salt does](security.md#what-the-salt-does).

When you set up a repository, onboard or run `klavo whoami`, Klavo asks for one more signature: your SSH key signs a public message that names your age key and your salt. That signature is your **proof**; see [Proofs](#proofs).

Only Ed25519 keys work. Klavo looks for agents at `SSH_AUTH_SOCK`, 1Password's and Bitwarden's agent sockets, and on Windows the OpenSSH named pipe that 1Password and Bitwarden also use. If several keys are available, it uses the one listed for you in `.sops.yaml`, or the only Ed25519 key it finds, or asks you to pick.

## People, machines and groups

- **People** have an SSH-derived age key, a salt and a proof, as above.
- **Machines** (CI runners, clusters) have a plain age key, stored wherever that machine keeps secrets. See [Machines and CI](ci.md).
- **Groups** cover parts of your repository with glob patterns, such as `secrets/staging/**`, and have people and machines as members.

Every file in a group is encrypted for exactly that group's members. **A file belongs to at most one group**: Klavo refuses patterns that overlap and names the files that would match both.

**Personal folders** aren't groups: once `klavo personal 'secrets/personal/{name}/**'` turns them on, every person and machine has a folder, here `secrets/personal/ana/**` for Ana, encrypted for them alone, and `klavo run` gives each their own. A file belongs to a group or to one person's folder, never both. See [Personal secrets](team.md#personal-secrets).

## What Klavo writes to `.sops.yaml`

`.sops.yaml` is Klavo's only configuration file, and Klavo edits it for you. It keeps its own section, which `sops` ignores, and generates the creation rules `sops` reads from it:

```yaml
# Managed by Klavo (https://klavo.dev). Edit with `klavo`, not by hand.
klavo:
  version: 1
  people:
    ana: { ssh: "ssh-ed25519 AAAA…", age: age1…, salt: AAECAwQFBgcICQoLDA0ODw, proof: U1NIU0lH… }
    ben: { ssh: "ssh-ed25519 AAAA…", age: age1…, salt: gUsih-l7NngTqcyLpFCa6w, proof: U1NIU0lH… }
  machines:
    ci: { age: age1… }
  groups:
    staging:
      paths: [ "secrets/staging/**" ]
      members: [ ana, ben, ci ]
    production:
      paths: [ "secrets/production/**" ]
      members: [ ana ]

creation_rules:
  - path_regex: ^secrets/staging/.*$   # generated from the staging group
    age: age1…,age1…,age1…
```

Generated rules come first so they take precedence. Rules Klavo didn't generate keep their place and content; `klavo status` shows them as "not managed by Klavo". After every change Klavo reads the file back and checks that only the intended thing changed; otherwise it writes nothing.

## Proofs

A person's `proof` is their SSH key's signature of a public message that names their age key and their salt. It goes into `.sops.yaml` next to their keys, and anyone can check it with the SSH public key listed beside it. It reveals nothing about the age key's private half, which comes from a signature of a different message. The exact messages are in [How your age key is derived](security.md#how-your-age-key-is-derived).

With it, a person's SSH key vouches for their age key and salt:

- A hand edit of someone's age key or salt, or someone's SSH key listed with another age key, no longer matches the proof. Klavo catches it before it encrypts anything for that entry.
- An entry without a salt or a proof counts the same way: it needs onboarding.
- `klavo status` flags such an entry, below the people.
- `klavo sync` refuses to run while any person's proof is invalid, and names them.
- `klavo set` and `klavo edit` refuse, for new and existing files alike, when a member of the file's group has an invalid proof.
- `klavo add` checks the proof in a `whoami` line before it writes anything.
- `klavo run` only decrypts, so it doesn't check proofs. Machines have no SSH key and no proof.

The way out is the same each time: that person runs `klavo onboard` on the branch. It picks a fresh salt and lists a new age key for them. Then:

- If the salt their entry has now still gives the age key it lists (only the proof was missing, say), `onboard` re-encrypts their files for the new key in the same commit.
- Otherwise a teammate in their groups runs `klavo sync` on that branch.

## Changes go through pull requests

Commands that change who can read what (`init`, `onboard`, `add`, `remove`, `grant`, `revoke`, `group`, `machine add`, `sync`) don't just edit files. They:

1. refuse to start if the files they'd touch have unrelated changes,
2. create a branch named `klavo/<action>-<name>` and commit (except `sync` on a branch that isn't the default one, which commits on that branch),
3. push it and print a link to open a pull request (for GitHub, GitLab and Bitbucket; otherwise the branch name).

`--no-commit` skips the branch and commit and leaves the changes in your working tree. How this works for onboarding someone is in [Working as a team](team.md).

## Without git

Klavo works in any folder with a `.sops.yaml`, whether or not it's a git repository, and whether or not git is installed. Outside a git repository:

- Klavo works from the nearest `.sops.yaml` in your current folder or above it. Without one, `klavo init` starts one in your current folder.
- The files it looks at are all the files under that folder, except those in hidden folders such as `.git` or `.venv`. Folders behind a symbolic link aren't searched, and a linked file is refused as it is in a repository.
- Commands that change who can read what make the change and say that nothing was committed. Share the changed files with your team the way you share the rest of the folder, and review changes to `.sops.yaml` before you rely on them.
- Nothing checks for unrelated changes first, and `status` and `sync` don't name the variables a change adds or removes, because there's no commit to compare with.
- Klavo doesn't know who was listed in earlier versions of `.sops.yaml`. After `klavo remove`, the removed person's or machine's key is one `sync` doesn't know, and `sync` keeps keys it doesn't know unless you drop them. Run `klavo sync --drop-unknown` (or answer yes when `sync` asks) to take it out of the files; `remove` reminds you.

## Data keys rotate; secrets don't

Klavo gives a file a new data key whenever someone loses access to it, and every time you change it with `set` or `edit`. That happens automatically and changes nothing for anyone who still has access.

Klavo never changes the secrets themselves: the passwords and tokens inside your files. After someone leaves, Klavo lists the secrets they could read, and your team decides what to rotate at the provider.
