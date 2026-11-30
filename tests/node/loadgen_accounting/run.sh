#!/bin/sh
# From repository root; invokes a real compiler and native socket regression.
# Run ONLY after the root explicitly authorizes that execution.
set -eu
TLC=${1:?usage: tests/node/loadgen_accounting/run.sh TLC}
D=tests/node/loadgen_accounting
OUT=${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/tl-loadgen-accounting.XXXXXX")}
mkdir -p "$OUT"
echo "loadgen_accounting build/evidence: $OUT"
# Disable remote build delegation, without blanking installed wrappers.
export SHIPPY_REMOTE_BUILD=0
export PYTHONDONTWRITEBYTECODE=1
python3 "$D/check.py" --self-test
TL0C=${TL0C:-$TLC} sh tests/crypto/tlc.sh build0 \
  src-tl/rt.tl src-tl/lib/mem.tl src-tl/lib/layout.tl src-tl/node/hex.tl src-tl/sys.tl src-tl/drivers/loadgen.tl -o "$OUT/loadgen"
python3 "$D/check.py" "$OUT/loadgen" --out "$OUT/results"
# Keep owned output on success/failure for review; never delete a caller's OUT.
python3 "$D/peer_close.py" "$OUT/loadgen" --out "$OUT/peer-close"
python3 "$D/blast_clients.py"
python3 "$D/peer_close.py" "$OUT/loadgen" --out "$OUT/peer-close-abort" --check-cleanup
