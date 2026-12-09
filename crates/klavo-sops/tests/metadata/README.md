# Metadata fixtures

Real output of `sops` 3.13.3, one file per format, each encrypted for the same two
throwaway age keys. `tests/metadata.rs` reads who can open each file and with which
rules; it never runs sops. The keys' secret halves were discarded after encrypting.

Public keys:

- `age19knczmy3u95jdm3x3g2ghhr70ec4g75y5dd3artc2e0cnw40sazsdpxtem`
- `age1rzg9nf5epv8csjq29fdg4ym77jm2kq5ffsa660q4naq2k0lddfws0hl4pl`

Generated once, with `$K1` and `$K2` set to those keys:

```sh
printf 'A: one\nB: two\nC: three\n' > plain.yaml
printf '{\n\t"A": "one",\n\t"B": "two",\n\t"C": "three"\n}\n' > plain.json
printf 'A=one\nB=two\nC=three\n' > plain.env
printf '[db]\nA = one\nB = two\nC = three\n' > plain.ini
printf 'some binary secret\n' > plain.key

for f in yaml json env ini; do
  sops encrypt --age $K1,$K2 --encrypted-regex '^(A|B)$' plain.$f > sample.$f
done
sops encrypt --age $K1,$K2 --input-type binary --output-type binary plain.key > sample.key
```

`sample.key` carries no rules: sops ignores every encryption selector for a file it stores
whole, and writes none of them into its metadata.

Two more INI files, from the same plaintext (`[db]`, `A = one`, `C = three`):

```sh
sops encrypt --age $K1,$K2 plain.ini > default.ini
sops encrypt --age $K1,$K2 --encrypted-regex '^(A#B|C)$' plain.ini > hash.ini
```

`default.ini` has sops's default rules. In `hash.ini` sops wraps the regex in backticks
(``encrypted_regex = `^(A#B|C)$` ``), because it contains `#`; the reader removes them.
