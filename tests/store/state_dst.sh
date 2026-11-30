#!/bin/sh
# State seam checks (src-tl/store/state.tl): genesis roots through state_*
# (incremental and full recompute must equal the published root), the state
# DST against a replay model (incl. state_destroy and EIP-161 deletes), the
# slab-full check, and its mutation canaries (each must be caught).
# Usage: sh tests/store/state_dst.sh [blocks [maxops [seeds]]]
#   (defaults 300 40 3; TLC selects the compiler, default tests/store/tlc, the seed)
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
BLOCKS=${1:-300}
MAXOPS=${2:-40}
SEEDS=${3:-3}
T=${TMPDIR:-/tmp}/tl-store-state.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
V=tests/store/vectors
"$TLC" build0 src-tl/rt.tl src-tl/exec/span.tl src-tl/lib/json.tl $S/drivers/genesis_vec.tl -o "$T/genesis_vec" >/dev/null || { echo "state build genesis_vec FAILED"; exit 1; }
"$TLC" build0 src-tl/units.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/mpt_mem.tl $S/state_root.tl $S/lines.tl $S/kv_rng.tl \
    $S/state.tl $S/state_r3_none.tl $S/drivers/state_dst.tl -o "$T/state_dst" >/dev/null || { echo "state build state_dst FAILED"; exit 1; }
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }
fail=0
while read -r name root; do
    [ "$root" = unknown ] && continue
    run "$T/genesis_vec" "$root" < $V/$name.json > "$T/$name.lines" || { echo "state genesis $name: convert FAILED"; fail=1; continue; }
    out=$(run "$T/state_dst" genesis < "$T/$name.lines"); rc=$?
    echo "state genesis $name: $out"; [ $rc -eq 0 ] || fail=1
done < $V/state_roots.txt
s=1
while [ $s -le $SEEDS ]; do
    out=$(run "$T/state_dst" dst $BLOCKS $MAXOPS $s 0); rc=$?
    echo "$out" | tail -n 3 | sed 's/^/state /'; [ $rc -eq 0 ] || fail=1
    s=$((s+1))
done
out=$(run "$T/state_dst" slab); rc=$?
echo "state $out"; [ $rc -eq 0 ] || fail=1
for c in 1 2 3 4 5; do
    out=$(run "$T/state_dst" dst 200 $MAXOPS 1 $c | tail -n 1)
    m=$(printf '%s\n' "$out" | tr ' ' '\n' | sed -n 's/^mismatches=//p')
    if [ "${m:-0}" = 0 ]; then echo "state FAIL canary $c not caught"; fail=1; else echo "state canary $c caught: mismatches=$m"; fi
done
[ $fail -eq 0 ] && echo "state: all ok" || echo "state: FAILED"
exit $fail
