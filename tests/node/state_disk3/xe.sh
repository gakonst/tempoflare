#!/usr/bin/env bash
# tests/node/state_disk3/xe.sh: disk3 as the cold tier of the execution
# engine xe (node/state_disk3_xe.tl, docs/engine/state_iface.md) against
# STATE_FILES=full. drivers/node_state_xe.tl plays xe's leader over the same
# dump: random blocks as write sets on random parents (destroys, account
# groups with commitments, slots), fork switches (xc_undo of the blocks off
# the new path, re-applied with xc_block), drops, commits through the
# stager, keys filled xe-owned and handed back once the watermark passes
# their last write, reads at the committed head, and rejected blocks (one
# new block in six: streamed, closed and rooted, then undone with xc_undo
# without d3_block_ws, before the block taken on the same parent). Full mode applies the same
# write sets through node/state_full.tl (src-tl/tests/d3xe_full.tl).
# Checks: every G, E, R (block root), J (rejected root) and C (commit) line alike per seed and
# r3 worker count, the driver's own checks (the stager's store root the
# head's after every commit, every fill the committed value, no entry left
# xe-owned at the end: fail=0), alike with a 1 MiB record budget (eviction
# around xe-owned entries), and the run covering switches, rebuilds of
# undone destroys, hand-backs, refills, reads, rejected blocks and rejected
# blocks that destroyed an account on a pending parent. Canaries
# (TL_D3E_CAN): 1 the stager stages a slot under another key's hashed keys,
# 2 xc_undo leaves r3's streamed mark at its range's start, 3 a forked
# reader trusts an xe-owned (stale) entry, 4 xc_undo of a range no pending
# block holds (a rejected block) streams none of its old values, 5
# d3_fv_take inserts answers without the epoch rule (evict-all, checked):
# each caught; 6 a committed block's kid freed in the block before it: the
# stager stops (95) with its message. r3 restarted under the stager past a
# small memory budget (catch-up of the xe blocks waiting in the stager's
# ring and of the pending blocks below r3's position): alike, with canaries
# TL_D3S_XCAN=1 and TL_D3E_CAN=7 caught. Every 4th commit a forked reader (d3_xe_reserve,
# d3_xe_reader) reads every key through d3_read while the owner waits, each
# value the committed state's; the runs must meet stale xe-owned entries
# there ("XR checks held stale"). Every run also has a forked reader
# answering the keys the driver posts ahead (d3_fv_post / d3_fv_take, with
# windows in which answers wait while blocks commit); the evict-all runs
# (TL_D3E_EVALL=1: every entry eviction may drop is evicted between blocks,
# so fills and the reader's answers meet evicted keys; TL_D3E_FVCHK=1:
# every answer inserted is checked against the store at the committed head)
# must match full mode too, with answers inserted and answers the epoch rule
# refused.
# Usage: bash tests/node/state_disk3/xe.sh [seeds (default 4)] [steps (default 300)]
set -euo pipefail
cd "$(dirname "$0")/../../.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
SEEDS=${1:-4}
STEPS=${2:-300}
PASS=0
FAIL=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
DRV=src-tl/drivers/node_state_xe.tl
DRIVER=$DRV XSHIM=src-tl/tests/d3xe_full.tl nice sh tests/node/state_disk/build.sh full "$W/xf" > /dev/null
D3_XE=1 DRIVER=$DRV XSHIM=src-tl/tests/d3xe_seam.tl nice sh tests/node/state_disk/build.sh disk3 "$W/x3" > /dev/null
V2=1 nice sh scripts/harness/build-datadir.sh "$W/dt2" > /dev/null
sh src-tl/node/genesis.sh tests/store/vectors/tempo_dev.json - > "$W/g.lines"
P0=0x20c0000000000000000000000000000000000000
P1=0x20c0000000000000000000000000000000000001
FE=0xfeec000000000000000000000000000000000000
python3 -I tests/store/temposb_gen.py "$W/d1.bin" "$P0,$P1,$FE" 1500 --blocks-per-addr 2 --seed 7 --zero-every 7 --dup-every 11
TL_V2_PREIMAGES=1 TL_V2_BUCKET=16 "$W/dt2" import "$W/a.v2" "$W/d1.bin" < "$W/g.lines" > "$W/imp.out"
ROOT2=$(sed -n 's/.* root=0x\([0-9a-f]*\).*/\1/p' "$W/imp.out" | head -1)

# xe's stager and r3's workers: the seam runs with both (TL_D3_STX=1, TL_D3_R3=1)
x3run() { # out seed [env...]
  local o=$1 s=$2; shift 2
  cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
  # shellcheck disable=SC2086
  env TL_D3_STX=1 TL_D3_R3=1 "$@" "$W/x3" "$STEPS" "$s" "$W/p.v2" ${XARGS:-} < "$W/g.lines" > "$o" 2> "$o.err"
}
cmp_runs() { # tag full.out disk.out
  if [ "$(grep -c '^[RC] ' "$2")" -gt 0 ] && diff <(grep '^[GERCJ] ' "$2") <(grep '^[GERCJ] ' "$3") > "$W/diff"; then
    ok "$1: $(grep -c '^R ' "$2") roots, $(grep -c '^J ' "$2") rejected, $(grep -c '^C ' "$2") commits alike"
  else
    bad "$1: full and disk3 differ: $(head -3 "$W/diff" | tr '\n' ' ')"
  fi
}
last() { tail -1 "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
T_SW=0; T_RB=0; T_REL=0; T_REF=0; T_RD=0; T_XR=0; T_XS=0; T_RJ=0; T_RJD=0
for s in $(seq 1 "$SEEDS"); do
  "$W/xf" "$STEPS" "$s" "$W/d1.bin" < "$W/g.lines" > "$W/f.out" || bad "seed $s: full run exit $?"
  [ "$(sed -n 's/^G //p' "$W/f.out" | awk '{print $2}')" = "$ROOT2" ] || bad "seed $s: full mode's start root is not the import's"
  for R in 1 4; do
    rc=0; x3run "$W/d.out" "$s" TL_D3_R3_W=$R || rc=$?
    t="seed $s R=$R"
    if [ "$rc" != 0 ]; then bad "$t: exit $rc: $(grep -h -m1 'state_disk3\|xe ' "$W/d.out.err" "$W/d.out" | head -1)"; continue; fi
    cmp_runs "$t" "$W/f.out" "$W/d.out"
    # the nonce ring's tables stay off in xe mode (node/state_disk3_hot.tl d3h_open)
    grep -q 'nonce ring .* off 13$' "$W/d.out" || bad "$t: the nonce ring's tables are not off (13): $(grep -m1 'nonce ring' "$W/d.out")"
    [ "$(last "$W/d.out" fail)" = 0 ] || bad "$t: driver checks: $(tail -1 "$W/d.out")"
    if [ "$R" = 4 ]; then
      T_SW=$((T_SW + $(last "$W/d.out" switches))); T_RB=$((T_RB + $(last "$W/d.out" rebuilds)))
      T_REL=$((T_REL + $(last "$W/d.out" releases))); T_REF=$((T_REF + $(last "$W/d.out" refills))); T_RD=$((T_RD + $(last "$W/d.out" reads)))
      T_XR=$((T_XR + $(awk '$1 == "XR" { print $2 }' "$W/d.out"))); T_XS=$((T_XS + $(awk '$1 == "XR" { print $4 }' "$W/d.out")))
      T_RJ=$((T_RJ + $(last "$W/d.out" rejects))); T_RJD=$((T_RJD + $(last "$W/d.out" rejdel)))
    fi
  done
done
if [ "$T_SW" -gt 0 ] && [ "$T_RB" -gt 0 ] && [ "$T_REL" -gt 0 ] && [ "$T_REF" -gt 0 ] && [ "$T_RD" -gt 0 ] && [ "$T_XR" -gt 0 ] && [ "$T_XS" -gt 0 ] && [ "$T_RJ" -gt 0 ] && [ "$T_RJD" -gt 0 ]; then
  ok "coverage: switches $T_SW, rebuilds $T_RB, hand-backs $T_REL, refills $T_REF, reads $T_RD, forked-reader checks $T_XR over $T_XS stale xe-owned entries, rejected $T_RJ (destroying on a pending parent $T_RJD)"
else
  bad "coverage: switches $T_SW, rebuilds $T_RB, hand-backs $T_REL, refills $T_REF, reads $T_RD, forked-reader checks $T_XR, stale entries $T_XS, rejected $T_RJ, destroying on a pending parent $T_RJD (each must be > 0)"
fi

# evict-all: eviction around xe-owned entries, slot misses under accounts
# xe holds, and the reader's answers taken late, each one checked
T_FT=0; T_FS=0
for s in $(seq 1 "$SEEDS"); do
  "$W/xf" "$STEPS" "$s" "$W/d1.bin" < "$W/g.lines" > "$W/f.out"
  rc=0; x3run "$W/d.out" "$s" TL_D3E_EVALL=1 TL_D3E_FVCHK=1 || rc=$?
  t="evict-all seed $s"
  if [ "$rc" != 0 ]; then bad "$t: exit $rc: $(grep -h -m1 'state_disk3\|xe ' "$W/d.out.err" "$W/d.out" | head -1)"; continue; fi
  cmp_runs "$t" "$W/f.out" "$W/d.out"
  [ "$(last "$W/d.out" fail)" = 0 ] || bad "$t: driver checks: $(tail -1 "$W/d.out")"
  fl=$(grep '^F ' "$W/d.out" | tail -1)
  T_FT=$((T_FT + $(echo "$fl" | tr ' ' '\n' | sed -n 's/^taken=//p'))); T_FS=$((T_FS + $(echo "$fl" | tr ' ' '\n' | sed -n 's/^stale=//p')))
done
if [ "$T_FT" -gt 0 ] && [ "$T_FS" -gt 0 ]; then
  ok "forked reader's fills: $T_FT answers inserted, $T_FS refused by the epoch rule"
else
  bad "forked reader's fills: $T_FT answers inserted, $T_FS refused by the epoch rule (each must be > 0)"
fi

# a 1 MiB record budget: eviction runs around the xe-owned entries
"$W/xf" "$STEPS" 1 "$W/d1.bin" < "$W/g.lines" > "$W/f.out"
rc=0; x3run "$W/d.out" 1 TL_V3_RT_MIB=1 || rc=$?
if [ "$rc" = 0 ]; then cmp_runs "1 MiB budget seed 1" "$W/f.out" "$W/d.out"; else bad "1 MiB budget: exit $rc"; fi

# r3 restarted under the stager past its memory budget (TL_D3_R3_XU=64 live
# units: a restart at most idles; TL_D3X_SLOW=2 and the stager's store
# checked every 8th commit, so entries wait in its ring at some restarts):
# the workers stop, the stager forks new ones over its pages, the waiting xe
# blocks stream in from xe's ring (d3e_xcatch), then the pending blocks
# below r3's position (d3e_xpath). At 1 and 4 workers every line alike,
# with restarts and restarts that caught entries up. Canaries: the catch-up
# streams nothing (TL_D3S_XCAN=1), the pending blocks are not streamed
# (TL_D3E_CAN=7): each caught.
T_XRS=0; T_XRC=0
for s in $(seq 1 "$SEEDS"); do
  "$W/xf" "$STEPS" "$s" "$W/d1.bin" < "$W/g.lines" > "$W/f.out"
  for R in 1 4; do
    rc=0; XARGS="0 0 8" x3run "$W/d.out" "$s" TL_D3_R3_W=$R TL_D3_R3_XU=64 TL_D3X_SLOW=2 || rc=$?
    t="r3 restarts seed $s R=$R"
    if [ "$rc" != 0 ]; then bad "$t: exit $rc: $(grep -h -m1 'state_disk3\|xe ' "$W/d.out.err" "$W/d.out" | head -1)"; continue; fi
    cmp_runs "$t ($(grep -c '^state_disk3: r3 restart ' "$W/d.out") restarts)" "$W/f.out" "$W/d.out"
    [ "$(last "$W/d.out" fail)" = 0 ] || bad "$t: driver checks: $(tail -1 "$W/d.out")"
    T_XRS=$((T_XRS + $(grep -c '^state_disk3: r3 restart ' "$W/d.out")))
    T_XRC=$((T_XRC + $(awk '$1 == "state_disk3:" && $3 == "restart" && $6 > 0' "$W/d.out" | wc -l)))
  done
done
if [ "$T_XRS" -gt 0 ] && [ "$T_XRC" -gt 0 ]; then ok "r3 restarts: $T_XRS, $T_XRC with entries caught up"; else bad "r3 restarts: $T_XRS, $T_XRC with entries caught up (each must be > 0)"; fi
for ce in TL_D3S_XCAN=1 TL_D3E_CAN=7; do
  caught=0
  for s in $(seq 1 "$SEEDS"); do
    "$W/xf" "$STEPS" "$s" "$W/d1.bin" < "$W/g.lines" > "$W/f.out"
    rc=0; XARGS="0 0 8" x3run "$W/d.out" "$s" TL_D3_R3_XU=64 TL_D3X_SLOW=2 $ce || rc=$?
    if [ "$rc" != 0 ] || [ "$(last "$W/d.out" fail)" != 0 ] || ! diff <(grep '^[GERCJ] ' "$W/f.out") <(grep '^[GERCJ] ' "$W/d.out") > /dev/null; then caught=1; break; fi
  done
  if [ "$caught" = 1 ]; then ok "restart canary $ce caught (seed $s)"; else bad "restart canary $ce not caught"; fi
done

# canaries: each must change a root, fail a driver check or stop the run
for c in 1 2 3 4 5; do
  caught=0
  ce=""
  [ "$c" = 5 ] && ce="TL_D3E_EVALL=1 TL_D3E_FVCHK=1"
  for s in $(seq 1 "$SEEDS"); do
    "$W/xf" "$STEPS" "$s" "$W/d1.bin" < "$W/g.lines" > "$W/f.out"
    # shellcheck disable=SC2086
    rc=0; x3run "$W/d.out" "$s" TL_D3E_CAN=$c $ce || rc=$?
    if [ "$rc" != 0 ] || [ "$(last "$W/d.out" fail)" != 0 ] || ! diff <(grep '^[GERCJ] ' "$W/f.out") <(grep '^[GERCJ] ' "$W/d.out") > /dev/null; then caught=1; break; fi
  done
  if [ "$caught" = 1 ]; then ok "canary $c caught (seed $s)"; else bad "canary $c not caught"; fi
done

# canary 6: a committed block's kid freed in the block before it; the
# stager's check (xk_reusable) must stop the run with its message
caught=0
for s in $(seq 1 "$SEEDS"); do
  rc=0; x3run "$W/d.out" "$s" TL_D3E_CAN=6 || rc=$?
  if [ "$rc" != 0 ] && grep -q 'xe stager: a kid freed before its block' "$W/d.out" "$W/d.out.err"; then caught=1; break; fi
done
if [ "$caught" = 1 ]; then ok "canary 6 caught by the stager's check (seed $s, exit $rc)"; else bad "canary 6 not caught by the stager's check"; fi

echo "state_disk3 xe: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
