---
title: Running your app
description: How klavo run turns secrets into environment variables without writing them to disk.
---

`klavo run` starts a command with your secrets as environment variables. The values exist only in that process's environment: nothing is written to disk, and the command never sees your key.

```sh
klavo run -- npm run dev
```

## Choosing secrets

By default, `run` decrypts every file in every group you can read. Name groups with `-g` (`--group`) to narrow it, repeated or comma-separated. Naming a group you aren't in is an error:

```sh
klavo run -g staging -- ./migrate.sh
klavo run -g staging -g payments -- npm test
klavo run -g staging,payments -- npm test
```

Everything after `--` is the command and its arguments, passed as they are.

You approve once per `run`, however many files it reads.

### Files that can't be used

- A file that needs a sync but that you can still decrypt is used, with a note saying someone in its group should run `klavo sync`.
- A file in your groups that you can't decrypt stops the run and tells you to run `klavo sync`. That happens when you were added to a group and nobody has re-encrypted its files for you yet.
- A file that isn't encrypted, or that Klavo can't read as a SOPS file, stops the run and says why.
- A file that is also encrypted with KMS, PGP, Vault, Azure, GCP or HuaweiCloud keys, or any key type Klavo doesn't know, is skipped, with a note. Klavo only manages files encrypted for age keys, and never hands anything else to `sops`.
- So is an INI file with syntax Klavo can't check: a value that may span lines (an unclosed `"""` or backtick, or a line ending in `\`), or a quoted key.
- A file sops stores as INI or whole (such as `.key` or `.env.production`) is skipped, with a note. `run` reads YAML, JSON and dotenv files, because only they hold named values.

## The command's exit code

The exit code of `klavo run` is the exit code of your command. If a signal ended your command on Unix, it's 128 plus the signal number. Ctrl-C and Ctrl-\ go to your command, not to Klavo, so your command decides what they do.

## How files become variables

| File | Becomes |
|---|---|
| dotenv (`.env`) | Each entry. Quotes are removed the way a dotenv parser would: `NAME="a b"` gives `a b`. |
| YAML or JSON with a flat top level | Each top-level string, number or boolean: `port: 5432` gives `port=5432`. |
| Kubernetes Secret | Each `stringData` entry, and each `data` entry base64-decoded (it must be UTF-8 text). |

Values nested deeper are skipped, with a one-line note naming the file and key.

If two files define the same name, `run` stops and names both files (never the value). Rename one of them, or narrow the run with `-g`.

## Denied names

Some names never pass, because a secret file setting them could change what your command runs, which libraries it loads or whom it trusts. If a file contains one, `run` stops and explains. Matching ignores case. The names are:

- `PATH`, `HOME`, `ENV`, `BASH_ENV`, `SHELL`, `IFS`, `PS4`, `PROMPT_COMMAND`
- `LD_*` and `DYLD_*` (which libraries load)
- `NODE_*`, which includes `NODE_OPTIONS` and `NODE_EXTRA_CA_CERTS`
- `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`
- `RUBYOPT`, `RUBYLIB`, `PERL5OPT`, `PERL5LIB`
- `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`
- `GIT_*` and `SSH_*`
- `*_PROXY`
- `SSL_CERT_FILE`, `SSL_CERT_DIR`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`
- `GNUPGHOME`
- `SOPS_*` and `KLAVO_*`
- `EDITOR`, `VISUAL`, `PAGER`, `TMPDIR`, `XDG_CONFIG_HOME`

A name that is empty or contains `=`, and a value that contains a null character, stop the run too.

If a tool really needs one of these, set it outside Klavo, in your shell or your tool's own configuration.

## What the command doesn't get

The child process gets the values, not your age key. Klavo also removes `KLAVO_AGE_KEY`, `SOPS_AGE_KEY` and `SOPS_AGE_KEY_FILE` from the environment it passes on, even if your shell set them.

## In CI

`run` works the same way with a machine key from `KLAVO_AGE_KEY` instead of a password manager; see [Machines and CI](ci.md).
