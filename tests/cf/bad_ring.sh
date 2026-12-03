#!/bin/sh
# tests/cf/bad_ring.sh [CORE.wasm]: non-ok blocks are visible in tf_status
# (src-tl/cf/badring.tl). The state core replays its recorded window
# (tests/cf/fixtures/state_*.bin.gz) with one block's finalization
# certificate tampered (a signature byte flipped) and a fresh instance after
# every window: that block, and only it, must be counted bad, with fin=bad
# in bad_fields and bad_last, kept across the restarts by the commit record,
# and every other block ok.
set -eu
core=${1:-target/cf/state.wasm}
d=$(dirname "$0")
f=$(ls "$d"/fixtures/state_*.bin.gz | head -n 1)
b=$(basename "$f" .bin.gz)
start=$(echo "$b" | cut -d_ -f2)
n=$(echo "$b" | cut -d_ -f3)
bad=$((start + 2))
o=$(mktemp)
trap 'rm -f "$o"' EXIT
# follow_host exits 1 when a block is bad, which is the point here
node "$d/follow_host.mjs" "$core" --replay "$f" --start "$start" --blocks "$n" --quiet --timeout 120 --restart-every 8 --tamper-fin "$bad" > "$o" || true
node "$d/bad_ring_check.mjs" "$o" "$n" "$bad"
