# Compatibility corpus

Real output of `sops` 3.13.3 for the fixtures in `plain/`, encrypted for the test-only
key in `tests/compat/test-key.txt`. Klavo's tests treat it as the source of truth:

- `encrypted/<name>`: `sops encrypt plain/<name>`. Klavo must read it and, writing it
  back unchanged, reproduce it byte for byte.
- `decrypted/<name>`: `sops decrypt encrypted/<name>`. Klavo's decrypted output must match.
- `encrypted/<name>.error`: present only when sops refused a fixture; Klavo must refuse it too.

`.sops.yaml` here decides what sops encrypts: `*.regex.yaml` files encrypt only `data` and
`stringData`, everything else uses sops's default rules.

Regenerate with `tests/compat/generate-corpus.sh` (needs sops 3.13.3 on `PATH`). Every value
in these files is made up.
