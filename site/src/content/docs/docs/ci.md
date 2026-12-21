---
title: Machines and CI
description: Plain age keys for CI runners and clusters, and a sync check for pull requests.
---

People unlock secrets with their password manager. Machines, such as CI runners and clusters, can't approve a signature, so they get a plain age key instead, stored wherever that machine keeps its secrets.

## Add a machine

```sh
klavo machine add ci -g staging
```

Klavo generates a new age key, adds its public half to `.sops.yaml` as the machine `ci` in the `staging` group, and prints the private half **once**:

```text
Machine ci added. Its private key, shown only this once:

AGE-SECRET-KEY-1…

Store it as a secret in your CI (for example a GitHub Actions secret) and expose it to Klavo as KLAVO_AGE_KEY.
```

Store it right away as a secret in your CI system. Then, still on the branch `machine add` created, run `klavo sync` so the staging files are encrypted for the new machine, and merge the pull request. Klavo doesn't keep a copy; if you lose it, add a new machine key and remove the old one.

To add a key that already exists, for example one your cluster generated, pass its public half:

```sh
klavo machine add cluster-staging --age age1… -g staging
```

## Use the key in CI

Klavo reads the machine key from `KLAVO_AGE_KEY`. When it's set, Klavo uses only that key and never contacts an SSH agent. A GitHub Actions job:

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm i -g @klavo/cli
      - run: klavo run -g staging -- npm test
        env:
          KLAVO_AGE_KEY: ${{ secrets.KLAVO_AGE_KEY }}
```

`SOPS_AGE_KEY` and `SOPS_AGE_KEY_FILE` work too, so the same secret serves `sops`-based tools. Klavo also decrypts with them on a laptop, next to your own key; where no SSH agent holds a key of yours, as in CI, they work like `KLAVO_AGE_KEY`.

The first `klavo` command in a fresh runner that needs `sops` downloads it, checked against a hash pinned in Klavo (see [The `sops` download](commands.md#the-sops-download) for the version and size). To avoid downloading from GitHub, or to work without network access, pick one:

- Cache `~/.klavo` between runs.
- Put the release file in a folder on the runner and set `KLAVO_SOPS_MIRROR` to that folder's full path. Klavo checks the file against the pinned hash and installs it.
- Set `KLAVO_SOPS_MIRROR` to the URL of your own mirror.
- Install `sops` yourself and point `KLAVO_SOPS` at it.

See [Environment variables](commands.md#environment-variables).

Give each environment its own machine and group: a CI key that can read staging secrets shouldn't be able to read production ones.

## Check that files are synced

`klavo status` exits with code 3 when something needs attention, such as a file that needs a sync. Run it on pull requests to catch a membership change that nobody synced:

```yaml
      - run: klavo status
```

It needs no key: it compares the recipients written in each file with the members in `.sops.yaml`.

## Clusters and Flux

Clusters don't need Klavo at all. Files are plain SOPS, so Flux, the SOPS operator, or anything else that decrypts SOPS with an age key reads them directly. Add the cluster's age public key with `klavo machine add <name> --age <key>` and grant it the groups it needs.

Flux's kustomize-controller and KSOPS read a Secret's `apiVersion`, `kind` and `metadata` before they decrypt it, so those must stay in plain text. Create the group with `--kubernetes`, or switch an existing one with `klavo group edit <group> --kubernetes` and run `klavo sync`. Its files then encrypt only `data` and `stringData`. See [Kubernetes Secrets](team.md#kubernetes-secrets).
