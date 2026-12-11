# Changelog

What changed in each release of Klavo. Versions follow
[Semantic Versioning](https://semver.org). While Klavo is at 0.x, a minor
release (0.2, 0.3) may change commands or what Klavo writes into a
repository; the notes say so when it does.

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
