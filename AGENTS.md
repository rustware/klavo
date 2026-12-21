# Working on Klavo

Klavo is one Rust crate, `crates/klavo`, with a small npm launcher in `npm/` and the website with the documentation in `site/`. [README.md](README.md) says what it does, and the [documentation](site/src/content/docs/docs/) how it is used.

| What | Where |
|---|---|
| The code, by area: `ops/` the commands, `config/` `.sops.yaml` with Klavo's section and the rules for sops, `sops/` running and installing sops, `key/` and `agent/` keys and SSH agents, `cli/` the command line and the full-screen view | `crates/klavo/src/` |
| Tests, one file for each area, such as `ops_sync.rs` for `src/ops/sync.rs` | `crates/klavo/tests/` |
| Helpers that all tests share | `crates/klavo/tests/common/` |
| The documentation, in the same pull request as a change that users notice | `site/src/content/docs/docs/*.md` |
| What changed in each release, written when releasing | `CHANGELOG.md` |

## Checks

Run only the checks that your change could have broken. Each test file is a program of its own that links all of Klavo, so the whole suite takes about a minute, and one test file about 1.5 seconds.

- **While editing:** `cargo check --all-targets`, not `cargo build`. After a change in `src/`, it takes 1 to 2 seconds, and `cargo build --all-targets` 4 to 6 (measured on 2026-12-21). The tests build what they need themselves.
- **Tests:** those of what you changed and of what uses it: `cargo test --test ops_sync`, several with `--test a --test b`, and unit tests in `src/` with `cargo test --lib <module path>`, such as `cargo test --lib files::`. A new variant of `Error` goes into `every_error` in `tests/errors.rs`, and `cargo test --test errors` checks that its message says what to do next.
- **The whole suite,** `cargo test --workspace`, only if the change reaches most of it: a dependency, `Cargo.toml` or `Cargo.lock`, `tests/common/`, or what nearly every command relies on, such as the config model or how sops runs. Not after every small fix, and not again after a review whose fixes are small.
- **Before a pull request:** `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`, as CI fails on both.
- **`npm/`:** `node --test` there, only if you changed it. **`site/`:** `npm ci` and `npm run build` there, which runs the site's checks and tests too, only if you changed the site itself. Text in the documentation alone needs no checks.

In the pull request, say what you ran.

## What CI checks that you may not

- **Linux, macOS and Windows.** Code behind `cfg(unix)` or `cfg(windows)` is only compiled on that system, so keep the other one in mind.
- **Rust 1.88**, the oldest that Klavo supports (`rust-version` in `Cargo.toml`). Don't use what is newer.
- **The oldest sops that Klavo accepts,** 3.13.2. The tests run against a real sops: the release that Klavo pins, installed into the build folder on the first run, which needs the network once. `KLAVO_TEST_SOPS` points them at another one.

## Rules

- **The repository is public.** Code, tests and documentation must not refer to internal planning documents: `tests/hygiene.rs` refuses words such as "plan 3", "decision 2", "§ 4", "ruling" and "ledger".
- **Change files with an editing tool, not with a script** such as `python`, `sed -i` or `perl`. A replacement in a script that doesn't find its text changes nothing, and says nothing.
