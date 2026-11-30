#!/bin/sh
# scripts/storage/mixw.py, which turns a mixed txgen preset's gas-share mix
# weights into count weights for load.sh (LOAD_MIX=gas): a three-entry spec
# (block and flow entries, a zero weight) gets w_i proportional to share_i /
# gas_i with every other byte kept, LOAD_MIX_GAS overrides the table, --check
# tells one entry from several, and an entry without gas is refused. Needs
# python3.
# Usage: sh tests/store/mixw.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
command -v python3 > /dev/null || { echo "store mixw SKIP (no python3)"; exit 0; }
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
fail=0; no() { echo "store mixw: $*"; fail=1; }
m() { python3 -I scripts/storage/mixw.py "$@"; }
printf 'templates:\n  a: {x: 1}\nmix:\n  - template: a\n    weight: 80 # kept\n  - {sequence: b, weight: 20}\n  - template: c\n    weight: 0\nother: 1\n' > "$t/s.yml"
printf 'mix:\n  - template: a\n    weight: 1\n  - template: c\n    weight: 0\n' > "$t/one.yml"
[ "$(m --check "$t/s.yml")" = 1 ] || no "--check: a two-entry mix is not mixed"
[ "$(m --check "$t/one.yml")" = 0 ] || no "--check: a one-entry mix is mixed"
# a: 80/100,000 gas, b: 20/400,000 gas -> 8e-4 : 5e-5 -> 941,176 : 58,824
LOAD_MIX_GAS=a=100000,b=400000 m "$t/s.yml" "$t/o.yml" > "$t/w" || no "rewrite failed"
grep -qx 'a share 80 gas 100000 weight 941176 tx_pct 94.12' "$t/w" || no "a: $(sed -n 1p "$t/w")"
grep -qx 'b share 20 gas 400000 weight 58824 tx_pct 5.88' "$t/w" || no "b: $(sed -n 2p "$t/w")"
printf 'templates:\n  a: {x: 1}\nmix:\n  - template: a\n    weight: 941176 # kept\n  - {sequence: b, weight: 58824}\n  - template: c\n    weight: 0\nother: 1\n' | cmp -s - "$t/o.yml" || no "rewritten spec differs: $(cat "$t/o.yml")"
LOAD_MIX_GAS=a=1 m "$t/s.yml" "$t/x.yml" > /dev/null 2>&1 && no "an entry without gas (b) was accepted"
if [ $fail = 0 ]; then echo "store mixw ok"; else echo "store mixw FAILED"; exit 1; fi
