---
title: Recovery
description: New laptops, lost keys, and leaked machine keys.
---

Your age key is calculated from your SSH key every time you need it, so recovering access is mostly about your SSH key.

## A new laptop

Install your password manager and sign in. Your SSH key syncs with it, and your salt is in the repository, so Klavo derives the same age key as before. Install Klavo and carry on; nothing else changes.

## Without your password manager's agent

Ed25519 signatures are the same through any agent, so the same key and the same salt give the same age key through OpenSSH's own agent. The salt is the one in your entry in `.sops.yaml`. If your password manager's agent isn't available (on a server, say, or after an update broke it):

1. Export the private key from your password manager into a file, for example `~/.ssh/klavo`.
2. Load it into OpenSSH's agent: `ssh-add ~/.ssh/klavo`.
3. Run `klavo key show`. It prints the same age public key as before.

What Klavo has the agent sign, and how it turns the signature into your age key, is in [How your age key is derived](security.md#how-your-age-key-is-derived).

Delete the exported file when you're done: as long as it exists, the key is on your disk without your password manager's protection.

## Switching password managers

Move the same SSH key to the new password manager (export it from the old one, import it into the new one) and you keep the same age key, because the salt stays in the repository.

If you create a new key instead, onboard again with it:

1. Find the new key's fingerprint (`SHA256:…`) with `klavo key list`.
2. Run `klavo onboard --key <fingerprint> --name <your listed name>`. It replaces your keys in `.sops.yaml` on a new branch.
3. A teammate runs `klavo sync` on that branch.

Both options matter. Klavo finds your entry by your SSH key, so with a new key it needs your name. And while an agent still holds the old key, Klavo picks that one, because `.sops.yaml` lists it, unless `--key` names the new one. (Removing the old key from your agents first works too.) If you're the only person in a group, add a teammate to it first: nobody else can re-encrypt that group's files for your new key.

## A lost SSH key

If the key is gone for good, the age key derived from it is gone too. Onboard again with a new key, and a teammate gives it access:

1. You create a new key and run `klavo onboard --name <your listed name>`. (If an agent still holds a key listed for you, add `--key <new key's fingerprint>`; see `klavo key list`.) It replaces your old keys in `.sops.yaml` on a new branch, and warns that it replaced them.
2. A teammate runs `klavo sync` on that branch and checks the new fingerprint with you.

If you were the only person in a group, nobody can decrypt that group's files any more. Keep at least two people in every group that matters.

## A key that may have leaked

What to do depends on which key it was. In every case, the old key could read the current values of every file it was a recipient of, so decide with your team which secrets to rotate at the provider.

### Your age key

Someone may have your age key, but not your SSH key. Run:

```sh
klavo onboard --new-key
```

It picks a new salt, so you get a new age key from the same SSH key. In the same run it re-encrypts the files your current age key reads for the new one, after you confirm who gains and loses access. Those files get new data keys. Merge the pull request.

### Your SSH key

Someone may have your SSH key. With it and your salt, which isn't secret, they can derive your age key. If you're the only person in a group, add a teammate to it first (see [Working as a team](team.md#onboarding-a-teammate-in-one-pull-request)), or nobody can re-encrypt its files for your new key.

1. Create a new SSH key, find its fingerprint with `klavo key list`, and run `klavo onboard --key <fingerprint> --name <your listed name>`. It replaces your keys in `.sops.yaml` on a new branch. (Without `--key`, Klavo would pick the old key, which an agent still holds and `.sops.yaml` lists, and change nothing.)
2. A teammate runs `klavo sync` on that branch and checks the new fingerprint with you. Your old key loses access and the files get new data keys.
3. Merge the pull request.

Once it's merged, delete the old SSH key from your password manager.

### A machine's key

For example, a machine's age key leaked from CI:

1. Add a new key: `klavo machine add <name>-2 -g <group>`. Run `klavo sync` on its branch and merge it.
2. Update your CI secret to the new key.
3. Remove the old machine: `klavo remove <name>`. It lists the secrets the machine could read.
4. Run `klavo sync` on that branch, so every file the old key could read gets a new data key, and merge it.
