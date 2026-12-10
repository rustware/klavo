# Compatibility corpus

Real output of `sops` 3.13.3 for the fixtures in `plain/`, encrypted for the test-only
key in the repository's [`tests/compat/test-key.txt`](../../../../tests/compat/test-key.txt).
Klavo's parser tests ([`format_corpus.rs`](../format_corpus.rs)) treat it as the source of
truth:

- `encrypted/<name>`: `sops encrypt plain/<name>`. Klavo must read it, with its metadata.
- `decrypted/<name>`: `sops decrypt encrypted/<name>`. The plaintext fixtures must parse to
  the same values, and Klavo, writing it back unchanged, must reproduce it byte for byte.
- `encrypted/<name>.error`: present only when sops refused a fixture; Klavo must refuse it too.

`.sops.yaml` here decides what sops encrypts:

- `*.regex.yaml`: only `data` and `stringData` (`encrypted_regex`).
- `*.enc-comment.yaml`: only values under a `# sops:enc` comment (`encrypted_comment_regex`).
- `*.plain-comment.yaml`: everything except values under a `# sops:plain` comment
  (`unencrypted_comment_regex`).
- `*.mac-only.yaml`: sops's default rules, with `mac_only_encrypted`.
- Everything else: sops's default rules.

Regenerate with the repository's
[`tests/compat/generate-corpus.sh`](../../../../tests/compat/generate-corpus.sh) (needs sops
3.13.3 on `PATH`). Every value in these files is made up.
