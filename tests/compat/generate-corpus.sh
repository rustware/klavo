#!/usr/bin/env bash
# Regenerate the compatibility corpus in crates/klavo-sops/tests/corpus from
# its plain/ fixtures, using the real sops binary and the test-only key.
#
#   encrypted/<name>        sops encrypt plain/<name>
#   decrypted/<name>        sops decrypt encrypted/<name>
#   encrypted/<name>.error  what sops said when it refused plain/<name>
set -euo pipefail

want="3.13.3"
root="$(cd "$(dirname "$0")/../.." && pwd)"
corpus="$root/crates/klavo-sops/tests/corpus"
export SOPS_AGE_KEY_FILE="$root/tests/compat/test-key.txt"

command -v sops >/dev/null || { echo "sops $want is required" >&2; exit 1; }
have="$(sops --version --check-for-updates=false 2>/dev/null | head -1 | awk '{print $2}')"
[ "$have" = "$want" ] || { echo "sops $want is required, found $have" >&2; exit 1; }

cd "$corpus"
rm -rf encrypted decrypted
mkdir -p encrypted decrypted
for path in plain/*; do
  name="$(basename "$path")"
  if sops encrypt --filename-override "$name" "$path" > "encrypted/$name" 2> "encrypted/$name.error"; then
    rm "encrypted/$name.error"
    sops decrypt --filename-override "$name" "encrypted/$name" > "decrypted/$name"
  else
    rm -f "encrypted/$name"
  fi
done
echo "corpus regenerated with sops $have"
