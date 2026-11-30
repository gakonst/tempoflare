#!/bin/sh
# Actual sig_secp and np_sig_recover, with the production full-state/crypto
# closure. The byte oracle is a table, not a copy of the helper's branches;
# real recovery uses the first two committed Tempo tx fixtures (both parities).
# Usage: sh tests/node/sig_normalize_v/run.sh tests/crypto/tlc.sh [new evidence dir]
set -eu
TLC=${1:-tests/crypto/tlc.sh}
S=src-tl
D=tests/node/sig_normalize_v
OUT=${2:-}
if [ -n "$OUT" ]; then
    [ ! -e "$OUT" ]
    mkdir -p "$OUT"
else
    OUT=$(mktemp -d)
    trap 'rm -rf "$OUT"' EXIT
fi
# Do not allow test-only crypto, state, executor or precompile substitutions.
unset CRYPTO_DIR STORE_DIR EXEC_DIR PC_FILES HANDLER_FILES FIN CERT_FILES KEEP_SRC DRIVER
# Runtime policy knobs cannot affect this regression. TL0C (the actual
# seed-style compiler selection, not TL_*) and build-wrapper identities stay.
for name in $(python3 -c 'import os; print(" ".join(k for k in os.environ if k.startswith(("TL_", "NB_"))))'); do
    unset "$name"
done
STATE_FILES=full
export STATE_FILES
. "$S/node/sources.sh" > /dev/null
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl \
    $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl \
    $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl \
    $HOOKS $TRIE "$D/check.tl" -o "$OUT/check"
python3 - <<'PY' > "$OUT/input"
from pathlib import Path

table = [2] * 256
table[0] = table[27] = 0
table[1] = table[28] = 1
table[35:256:2] = [0] * len(table[35:256:2])
table[36:256:2] = [1] * len(table[36:256:2])
print(*table, sep="\n")
rows = Path("tests/crypto/secp256k1/tempo_txs.txt").read_text().splitlines()[:2]
assert len(rows) == 2
for parity, row in enumerate(rows):
    h, r, s, p, sender = row.split()
    assert int(p) == parity and len(h) == len(r) == len(s) == 64 and len(sender) == 40
    print(row)
PY
"$OUT/check" < "$OUT/input"
