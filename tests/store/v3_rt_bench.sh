#!/bin/sh
# The record table's probe costs (src-tl/store/drivers/v3_rt_bench.tl):
# fill, hit, hit with its value read, repeat, miss, batched hit and a
# block's write-back, in ns per op over N slot entries. Smoke only (ratios
# on one host; interleave a base build through BINS). Not in any group.
# Usage: sh tests/store/v3_rt_bench.sh [N (2000000)] [Q (500000)] [runs (3)]
#   env: BINS (space-separated prebuilt drivers to interleave; default this
#   tree's), DIST (the repeat distance, 64)
set -eu
cd "$(dirname "$0")/../.."
N=${1:-2000000}
Q=${2:-500000}
RUNS=${3:-3}
TLC=${TLC:-tests/store/tlc}
if [ -z "${BINS:-}" ]; then
    T=${TMPDIR:-/tmp}/tl-v3rt-bench.$$
    mkdir -p "$T"
    trap 'rm -rf "$T"' EXIT
    S=src-tl/store
    "$TLC" build0 src-tl/rt.tl src-tl/sys.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/pages.tl $S/seed.tl $S/v3_rt.tl $S/drivers/v3_rt_bench.tl -o "$T/vb" > /dev/null
    BINS="$T/vb"
fi
r=1
while [ $r -le "$RUNS" ]; do
    for b in $BINS; do
        printf '%s: ' "$b"
        nice "$b" "$N" "$Q" 1 "${DIST:-64}"
    done
    r=$((r + 1))
done
