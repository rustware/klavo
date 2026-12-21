---
title: Running your app
description: How klavo run turns secrets into environment variables without writing them to disk.
---

`klavo run` starts a command with your secrets as environment variables. The values exist only in that process's environment: nothing is written to disk, and the command never sees your key.

```sh
klavo run -- npm run dev
```

## Choosing secrets

By default, `run` decrypts every file in every group you can read, and the files in your [personal folder](team.md#personal-secrets). Everyone's personal files can use the same variable names, and each person gets their own values. Name groups with `-g` (`--group`) to narrow it, repeated or comma-separated; your personal folder is still read. Naming a group you aren't in is an error:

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
- A file whose decrypted text holds a variable its encrypted file doesn't show stops the run. `sops` prints a decrypted comment as it is, so a comment forged with a line break in it could otherwise add a variable that no review sees.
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

Only names made of letters, digits and `_`, and that don't start with a digit, become variables. Any other name, such as `tls.crt` or `my-key`, is skipped with a note naming the file and key. Set those in another way, or rename the key.

If two files define the same name, `run` stops and names both files (never the value). Rename one of them, or narrow the run with `-g`.

## Denied names

Some names never pass, because a secret file setting them could change what your command runs, which libraries it loads, whom it trusts or where it connects. If a file contains one, `run` stops and explains. Matching ignores case. The names are:

- **Shell and startup:** `PATH`, `HOME`, `ENV`, `BASH_ENV`, `BASH_*`, `BASHOPTS`, `SHELLOPTS`, `SHELL`, `IFS`, `PS0` to `PS4`, `PROMPT`, `PROMPT_COMMAND`, `ZDOTDIR`, `CDPATH`, `INPUTRC`
- **Libraries and locale:** `LD_*`, `DYLD_*`, `GCONV_PATH`, `LOCPATH`
- **Node:** `NODE_*` (which includes `NODE_OPTIONS`), `NPM_CONFIG_SCRIPT_SHELL`, `NPM_CONFIG_USERCONFIG`, `NPM_CONFIG_GLOBALCONFIG`, `NPM_CONFIG_NODE_OPTIONS`, `YARN_YARN_PATH`
- **Other languages and build tools:** `PYTHON*`, `LUA_INIT*`, `RUBYOPT`, `RUBYLIB`, `PERLLIB`, `PERL5*`, `JAVA_TOOL_OPTIONS`, `*JAVA_OPTIONS`, `CLASSPATH`, `MAVEN_OPTS`, `GRADLE_OPTS`, `DOTNET_STARTUP_HOOKS`, `CORECLR_*`, `COMPLUS_*`, `PHPRC`, `PHP_INI_SCAN_DIR`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC`, `MAKEFILES`, `MAKEFLAGS`, `BUNDLE_GEMFILE`, `GOFLAGS`, `ERL_AFLAGS`, `ERL_ZFLAGS`, `ELIXIR_ERL_OPTIONS`
- **Programs your command may start:** `BROWSER`, `LESSOPEN`, `LESSCLOSE`, `PAGER`, `MANPAGER`, `EDITOR`, `VISUAL`, `TERMINFO*`
- **Where tools connect and what they trust:** `KUBECONFIG`, `DOCKER_CONFIG`, `AWS_CONFIG_FILE`, `GIT_*`, `SSH_*`, `*_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GNUPGHOME`
- **Klavo and `sops`:** `SOPS_*` and `KLAVO_*`
- **Folders:** `TMPDIR`, `XDG_*`
- **Windows:** `COMSPEC`, `PATHEXT`, `PSMODULEPATH`

The list is best effort. It can't know every program, and a broad prefix such as `AWS_*` would block real secrets, so a program Klavo doesn't know may read a name that isn't listed. A value that contains a null character stops the run too.

If a tool really needs one of these, set it outside Klavo, in your shell or your tool's own configuration.

## Who can add variables

Anyone who can push a branch can add a file to a group's paths, and so add variables to that group's `run`, using only the group's public keys, which are in `.sops.yaml`. They need no private key. Once the branch is merged, `klavo run` passes those variables to your command. Review new key names in secret files like code. Names are plain text in diffs, even though values are encrypted.

To help with that review, `klavo status` and the plan `klavo sync` shows name the variables a branch adds or removes, per group:

```text
Variables `klavo run` would set that changed since `main`:
  prod: added `DEBUG_HOOK`, `TOKEN`; removed `OLD_KEY`
```

They compare the group files in your working tree with the ones where your branch left the default branch, or, on the default branch, with the last commit, so they also show changes you haven't committed. Names come from the encrypted files, so this needs no key. It's information, not a gate: nothing is asked, and the exit code stays the same. It needs git's history: without a commit to compare with, as in a repository with no commits yet, there is no such block. When sops encrypted a Kubernetes Secret's `kind` too, Klavo can't tell it from another file without decrypting it, so the list also has the names its other top-level keys would give.

## What the command doesn't get

The child process gets the values, not your age key. Klavo also removes `KLAVO_AGE_KEY`, `SOPS_AGE_KEY` and `SOPS_AGE_KEY_FILE` from the environment it passes on, even if your shell set them.

## In CI

`run` works the same way with a machine key from `KLAVO_AGE_KEY` instead of a password manager; see [Machines and CI](ci.md).
