#!/usr/bin/env bash
# tests/cf_store/run.sh: the cf state store's gate (cf/store.tl over
# cf/pg_sim.tl; drivers/cf_store_dst.tl). Per seed, at the default sizes
# (cf/store_cfg.tl), at the full-state wasm core's (cf/store_cfg_wasm.tl)
# and at tiny ones (tests/cf_store/tiny_cfg.tl: every
# cache evicts all the time): random blocks with checkpoints, reverts,
# roots in the middle, aborts, crashes in the middle of a block, after its
# root and in the middle of its commit (the device dies after a random
# number of writes); every root equal to store/mpt.tl's from scratch and
# every reopen reading back the committed state. Then the device as a file:
# a run's last commit is what a reopen finds, and a run killed (SIGKILL) at
# three points reopens at one of its commits. Then the canaries (seeded
# bugs, cs_canary 1..6): each must fail in some of seeds 1..3.
# Usage: bash tests/cf_store/run.sh [seeds (default 8)] [blocks (default 300)]
set -euo pipefail
cd "$(dirname "$0")/../.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
SEEDS=${1:-8}
BLOCKS=${2:-300}
PASS=0
FAIL=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
nice sh tests/cf_store/build.sh "$W/dst"
nice sh tests/cf_store/build.sh "$W/dstt" tests/cf_store/tiny_cfg.tl
nice sh tests/cf_store/build.sh "$W/dstw" src-tl/cf/store_cfg_wasm.tl
for b in dst dstt dstw; do
  for s in $(seq 1 "$SEEDS"); do
    rc=0
    "$W/$b" "$BLOCKS" "$s" > "$W/o" 2>&1 || rc=$?
    if [ "$rc" = 0 ]; then
      ok "$b seed $s: $(tr ' ' '\n' < "$W/o" | grep -E '^(commits|aborts|crash_block|crash_root|crash_commit|evict_s|evict_n)=' | tr '\n' ' ')"
    else bad "$b seed $s: exit $rc $(tail -1 "$W/o")"; fi
  done
done
# the device as a file: a clean run, then its reopen
rc=0
"$W/dst" "$BLOCKS" 7 0 "$W/dev1" 1 > "$W/f1" 2>&1 || rc=$?
h=$("$W/dst" 0 1 0 "$W/dev1" | sed -n 's/^H //p')
last=$(grep '^C ' "$W/f1" | tail -1 | cut -c3-)
if [ "$rc" = 0 ] && [ -n "$h" ] && [ "$h" = "$last" ]; then ok "file device: reopened at the last commit ($h)"; else bad "file device: exit $rc, reopened at '$h', last commit '$last'"; fi
# killed runs
ER=56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421
for ms in 300 800 1500; do
  rm -f "$W/dev2"
  "$W/dst" 100000 8 0 "$W/dev2" 1 > "$W/f2" 2>&1 & p=$!
  sleep "$(awk -v m="$ms" 'BEGIN { printf "%.3f", m / 1000 }')"; kill -9 "$p" 2> /dev/null || :; wait "$p" 2> /dev/null || :
  h=$("$W/dst" 0 1 0 "$W/dev2" | sed -n 's/^H //p')
  if [ "$h" = "0 $ER" ] || grep -qx "C $h" "$W/f2"; then ok "file device: killed at $ms ms, reopened at a commit (block ${h%% *} of $(grep -c '^C ' "$W/f2") printed)"
  else bad "file device: killed at $ms ms, reopened at '$h'"; fi
done
# canaries
for c in 1 2 3 4 5 6; do
  caught=0
  for s in 1 2 3; do
    for b in dst dstt; do
      "$W/$b" "$BLOCKS" "$s" "$c" > /dev/null 2>&1 || caught=$((caught + 1))
    done
  done
  [ "$caught" -ge 1 ] && ok "canary $c caught in $caught of 6 runs" || bad "canary $c not caught"
done
echo "cf_store: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
