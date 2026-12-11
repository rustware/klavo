# Klavo

Team secrets that live in your repo, unlocked by your fingerprint.

Klavo keeps your team's secrets encrypted in git with [SOPS](https://github.com/getsops/sops)
and [age](https://age-encryption.org). Each person's key comes from their password
manager's SSH agent, so every use is approved with Touch ID or Windows Hello and no key
file ever sits on disk. Machines such as CI use plain age keys. Klavo manages who can read
which files, onboarding by pull request, and running your app with the right values.

Klavo is one binary. It runs the official `sops` release for the encryption, and fetches it,
checked against a pinned hash, the first time it needs it: there's no `sops` or `age` to install.

## Install

```sh
npm i -g @klavo/cli   # or run it once with: npx @klavo/cli
cargo install klavo   # builds from source
```

Binaries for macOS, Linux and Windows are on [GitHub Releases](https://github.com/rustware/klavo/releases),
with a `SHA256SUMS` file and build provenance you can check:

```sh
gh attestation verify <the archive you downloaded> --repo rustware/klavo
```

## Quick start

```sh
klavo init                          # set up the repository, with you in the default group
klavo edit secrets/app.env          # write secrets in your editor; Klavo encrypts them
klavo run -- npm run dev            # run your app with them as environment variables
```

`klavo` alone opens the full-screen view: the people, the groups and every secret file, with a key for each command.

## Documentation

Read the documentation on [klavo.dev](https://klavo.dev), or [here in the repository](https://github.com/rustware/klavo/blob/main/site/src/content/docs/docs/README.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in Klavo by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
