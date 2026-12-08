---
title: Running your app
description: How klavo run turns secrets into environment variables without writing them to disk.
---

`klavo run` starts a command with your secrets as environment variables. The values exist only in that process's environment: nothing is written to disk, and the command never sees your key.

```sh
klavo run -- npm run dev
```

## Choosing secrets

By default, `run` decrypts every file in every group you can read. Name groups with `-g` to narrow it, repeated or comma-separated:

```sh
klavo run -g staging -- ./migrate.sh
klavo run -g staging -g payments -- npm test
klavo run -g staging,payments -- npm test
```

Everything after `--` is the command and its arguments, passed as they are.

You approve once per `run`, however many files it reads. The exit code of `klavo run` is the exit code of your command.

## How files become variables

| File | Becomes |
|---|---|
| dotenv (`.env`) | Each entry. Quotes are removed the way a dotenv parser would: `NAME="a b"` gives `a b`. |
| YAML or JSON with a flat top level | Each top-level string, number or boolean: `port: 5432` gives `port=5432`. |
| Kubernetes Secret | Each `stringData` entry, and each `data` entry base64-decoded (it must be UTF-8 text). |

Values nested deeper are skipped, with a one-line note naming the file and key.

If two files define the same name, `run` stops and names both files (never the value). Rename one of them, or narrow the run with `-g`.

## Denied names

Some names never pass, because a secret file setting them could change what your command runs or whom it trusts. If a file contains one, `run` stops and explains. Matching ignores case. They include:

- `PATH`, `HOME`, `ENV`, `BASH_ENV`
- `LD_*` and `DYLD_*` (which libraries load)
- `NODE_OPTIONS` and every `NODE_*`
- `PYTHONPATH`, `RUBYOPT`, `PERL5OPT`, `JAVA_TOOL_OPTIONS`
- `GIT_*` and `SSH_*`
- `*_PROXY`
- `SSL_CERT_FILE` and other CA-bundle variables

If a tool really needs one of these, set it outside Klavo, in your shell or your tool's own configuration.

## What the command doesn't get

The child process gets the values, not your age key. Klavo also removes `SOPS_AGE_KEY` and `KLAVO_AGE_KEY` from the environment it passes on, even if your shell set them.

## In CI

`run` works the same way with a machine key from `KLAVO_AGE_KEY` instead of a password manager; see [Machines and CI](ci.md).
