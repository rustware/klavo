# Changelog

What changed in each release of Klavo. Versions follow
[Semantic Versioning](https://semver.org). While Klavo is at 0.x, a minor
release (0.2, 0.3) may change commands or what Klavo writes into a
repository; the notes say so when it does.

## Unreleased

- Personal folders: `klavo personal 'secrets/personal/{name}/**'` gives
  every person and machine a folder encrypted for them alone, for secrets
  such as a personal client certificate. Klavo writes one creation rule per
  person and machine, and `klavo run` always reads your own folder, so
  everyone can use the same variable names. A folder needn't exist until it
  holds a file. `klavo personal --off` turns them off while no personal file
  exists. Personal folders make the `klavo:` section `version: 2`, which
  Klavo 0.1 refuses with a message to update Klavo, so everyone on the team
  needs this version. Repositories without them stay at version 1.
- `--kubernetes` on `klavo group add` and `klavo group edit` makes a group's
  rules encrypt only `data` and `stringData`
  (`encrypted_regex: "^(data|stringData)$"`), as Flux and KSOPS need, instead
  of editing `.sops.yaml` by hand. `klavo group edit --no-kubernetes` goes
  back. `klavo sync` moves existing Secrets to the new rules: it lets their
  `apiVersion`, `kind`, `metadata`, `type` and `immutable` become plain text,
  and still refuses anything else the rules would expose.
- `klavo group edit` takes no patterns when it only changes the rules.
- `klavo set` and `klavo edit` suggest `--kubernetes` after saving a
  Kubernetes Secret in a group that encrypts every value, and `klavo set`
  explains that a `--kubernetes` group only takes Kubernetes Secrets.
- `klavo status` lists the personal folders, says which groups use the
  Kubernetes rules, and whose each personal file is.
- The full-screen view lists each person's and machine's groups on the line
  under their name, counting those that don't fit, as in
  `default, staging (+4)`, instead of a column per group that ran out of
  room. It shows whose each personal file is and where your own folder is,
  `p` sets personal folders, `n` asks whether a new group holds Kubernetes
  Secrets, and `t` turns that on or off for a group.

## 0.1.2 - 2026-12-12

- When the npm package can't find Klavo's binary for your platform, its
  message also names a likely cause it used to leave out: a `node_modules`
  folder copied or mounted from another operating system, such as one
  installed on macOS and used inside a Linux container.
- The link to the documentation in the README works on crates.io.
- Releases are published to npm and crates.io without a stored token: both
  registries trust this repository's release workflow itself.

## 0.1.1 - 2026-12-11

- The npm package is `@klavo/cli`: install Klavo with `npm i -g @klavo/cli`,
  or run it once with `npx @klavo/cli`. The command is still `klavo`. This is
  the first version on npm; 0.1.0 reached crates.io only.
- The `secrets/README.md` that `klavo init` writes gives that install
  command.

## 0.1.0 - 2026-12-11

First release, on crates.io only.

- Secrets stay in your repository as ordinary SOPS files encrypted with age,
  so a team that already uses SOPS can adopt Klavo, and stop using it, without
  converting anything.
- Each person's key is calculated from a signature made by the SSH agent of
  their password manager (1Password, Bitwarden) or of OpenSSH. No key file is
  kept on disk, and the password manager asks for an approval each time.
  Machines such as CI use plain age keys.
- People, machines and groups are kept in `.sops.yaml`. `klavo init`,
  `onboard`, `whoami`, `add`, `remove`, `grant`, `revoke`, `group` and
  `machine add` change who can read what; `sync` re-encrypts the files to
  match, and `status` shows what needs it.
- `klavo edit` and `klavo set` change secrets, and `klavo run` starts a
  command with them as environment variables.
- `klavo` alone opens a full-screen view of the people, the groups and every
  secret file.
- Klavo runs the official `sops` release. It downloads it the first time it's
  needed, checks it against a hash built into Klavo, and checks it again
  before every use.
- Klavo works in a folder without git. In a git repository, `status` and
  `sync` also name the variables a branch adds or removes.
- Runs on macOS, Linux and Windows. Install it with `cargo install klavo`.
