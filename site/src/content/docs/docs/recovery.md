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

To see what Klavo has the agent sign, put your salt (the `salt:` line of your entry) in the message yourself: `printf 'klavo age key v2\n<salt>' > msg`, then `ssh-keygen -Y sign -f ~/.ssh/klavo -n klavo.dev/age-key msg`. Klavo asks the agent to sign that same message and calculates your age key from the signature, so use `klavo key show` rather than doing it by hand.

Delete the exported file when you're done: as long as it exists, the key is on your disk without your password manager's protection.

## Switching password managers

Move the same SSH key to the new password manager (export it from the old one, import it into the new one) and you keep the same age key, because the salt stays in the repository. If you create a new key instead, onboard again with it: run `klavo onboard`, which replaces your key in `.sops.yaml`, and have a teammate run `klavo sync` on your branch.

## A lost SSH key

If the key is gone for good, the age key derived from it is gone too. A teammate replaces you:

1. You create a new key and run `klavo onboard`. It replaces your old key in `.sops.yaml` on a new branch.
2. A teammate runs `klavo sync` on that branch and checks the new fingerprint with you.

If you were the only person in a group, nobody can decrypt that group's files any more. Keep at least two people in every group that matters.

## A key that may have leaked

If someone else may have your SSH key, or a machine's age key leaked from CI:

1. Remove it: `klavo remove <name>`, or for a person, onboard again with a new key.
2. Run `klavo sync`. Every file the old key could read gets a new data key.
3. Look at the list `remove` printed and decide which secrets to rotate at the provider. The old key could read their current values.

For a machine, add a new key first (`klavo machine add <name>-2 -g <group>`), update your CI secret, then remove the old machine.
