#!/usr/bin/env bash
# tests/node/state_disk3/nonce_bench.sh: the expiring-nonce mark on
# STATE_FILES=disk3 timed per block (src-tl/tests/d3_nonce_bench.tl): a
# store whose Nonce precompile holds a ring of RING hashes that came round
# (nonce_dump.py), then BLOCKS blocks of TXS marks each, every block
# committed. Prints the driver's line per run: execution ns per mark and
# the process's minor page faults per block during the marks, and the same
# for the root, seal, commit and between-blocks work. Smoke only (ratios on
# one host, interleaved runs).
# Usage: bash tests/node/state_disk3/nonce_bench.sh [runs (3)]
#   env: RING (100000) BLOCKS (40) TXS (2000) WARM (4) DIR (a kept work
#   dir: its store is reused) BINS (space-separated prebuilt drivers to
#   interleave; default: build this tree's) and any TL_* knob.
set -euo pipefail
cd "$(dirname "$0")/../../.."
RUNS=${1:-3}
RING=${RING:-100000}
BLOCKS=${BLOCKS:-40}
TXS=${TXS:-2000}
WARM=${WARM:-4}
W=${DIR:-$(mktemp -d)}
mkdir -p "$W"
[ -n "${DIR:-}" ] || trap 'rm -rf "$W"' EXIT
if [ -z "${BINS:-}" ]; then
  DRIVER=src-tl/tests/d3_nonce_bench.tl nice sh tests/node/state_disk/build.sh disk3 "$W/nb" > /dev/null
  BINS="$W/nb"
fi
if [ ! -s "$W/n$RING.v2" ]; then
  V2=1 nice sh scripts/harness/build-datadir.sh "$W/dt2" > /dev/null
  sh src-tl/node/genesis.sh tests/store/vectors/tempo_dev.json - > "$W/g.lines"
  P0=0x20c0000000000000000000000000000000000000
  python3 -I tests/store/temposb_gen.py "$W/d.bin" "$P0" 100 --blocks-per-addr 2 --seed 7
  python3 -I tests/node/state_disk3/nonce_dump.py "$W/d.bin" "$RING" 3 "$(nproc)"
  TL_V2_BUCKET=16 "$W/dt2" import "$W/n$RING.v2" "$W/d.bin" < "$W/g.lines" > /dev/null
  rm -f "$W/d.bin"
fi
for r in $(seq 1 "$RUNS"); do
  for b in $BINS; do
    cp --sparse=always "$W/n$RING.v2" "$W/run.v2"; rm -f "$W/run.v2.wal"
    printf '%s run %s: ' "$b" "$r"
    "$b" "$BLOCKS" "$TXS" "$W/run.v2" "$WARM" < "$W/g.lines" | grep -E '^B |nonce ring' | tr '\n' ' '
    echo
  done
done
