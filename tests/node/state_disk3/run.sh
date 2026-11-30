#!/usr/bin/env bash
# tests/node/state_disk3/run.sh: STATE_FILES=disk3 (node/state_disk3.tl,
# the backend at layer 2 over the record table store/v3_rt.tl and datadir
# v2; docs/engine/disk3.md) against STATE_FILES=full. One genesis and
# dump: full mode loads the dump into its tables (prestate_bloat_file, as
# a v0 datadir's node does) and disk3 opens it imported into a datadir v2
# store, with slot preimages and without; both start at the same root.
# Then drivers/node_state_disk.tl's
# overlay workload (random blocks on random parents, checkpoints and
# reverts, seals, aborts, drops, finality commits, destroys, has_storage
# and exists reads, 48 pipelined blocks, stacked blocks, a 1,048,576-write
# block) per seed: every G, E, R (root) and C (commit) line alike, and in
# disk3 the store's own root after every commit the head's, and at least 40
# of the 48 pipelined blocks finalized from their kept roots (one root per
# block).
# Restart: disk3's store, reopened, starts at its last commit's root and
# a second workload passes the run's own checks.
# Kills: each seed's disk3 run, on a fresh copy, killed (SIGKILL) early and
# later; the reopened store starts at the import's root, one of the seed's
# commits or a sealed block below one, and passes a second workload.
# Eviction: with a 1 MiB record budget (TL_V3_RT_MIB=1) the runs stay alike
# and the table evicts at least once.
# Without preimages: alike too (a destroy needs no raw slot keys in disk3;
# has_storage compares hashed keys), or a stop with exit 97, never anything
# else.
# Nonce: a store whose expiring-nonce precompile holds a ring that came
# round, the workload's check_and_mark, a 1 MiB budget: alike, and the
# ring and seen answers (node/state_disk3_hot.tl) each the store's; with
# the feeder on, the entries it makes resident too, and its canary caught.
# Split seen answers: a forked reader as the split mempool process reads
# noted seen slots while the owner commits, syncs and evicts: alike, every
# answer from the seen set the store's, an oracle for views older than the
# tables, both canaries (generation, epoch bound) caught.
# Pipelined (W3, node/state_disk3_pipe.tl, TL_PIPE=1 with TL_D3_R3=1): the
# driver's pipeline phase as the pipelined validator runs it (each block's
# root deferred to r3's workers with the block open, the next block
# executed over it before the root is attached, the oldest finalized with
# the pending block above it, pending blocks dropped and rebuilt, roots out
# of turn over and at the pending block: the driver's stray argument) in
# full mode (the fake that roots at pp_st_defer) and in disk3, inline and
# at 1 and 4 workers: every G, E, R and C line alike, most blocks deferred,
# attached and kept at their attach, some settled early, and at least 30
# of the 48 finalized from their kept layers; with r3 restarts every
# finalization, merges every block (each checks its given root), a 1 MiB
# table budget, and with TL_D3_R3=0 (every deferral refused) alike too; a
# pipelined run killed (SIGKILL) and reopened starts at a commit; canaries
# (the keep at an attach staged with the open block shown; a root taken
# off by a bit) caught. PIPE_ONLY=1: only these.
# r3 restarted under the stager past its memory budget: see xrest_runs.
# XREST_ONLY=1: only these.
# Build child (W1, node/state_disk3_kid.tl): blocks built by forked children
# over the path preloaded and loaded by the validator, and watchers reading
# while it commits; see kid_runs. KID_ONLY=1: only these.
# Verifier workers (W1, node/state_disk3_par.tl): N forked workers reading
# through their base while the validator verifies and goes on, and
# persistent ones taking a hand per block; see par_runs. PAR_ONLY=1: only
# these.
# Wrap (tests/node/state_disk3/wrap.sh): counters and ring offsets driven
# past their wrap with small sizes, at the end.
# The shared index's banks (store/v2.tl v2sx_*): see sx_runs. SX_ONLY=1:
# only these.
# DESTROYS_ONLY="2 4": only the nonce runs with destroys of the
# precompile, for those seeds (see destroy_runs).
# PART=a, b or c: only that third of the rest (no section above; the wrap
# script runs in c); the three and every section above run what one run
# without them does.
# Usage: bash tests/node/state_disk3/run.sh [seeds (default 4)] [steps (default 400)]
set -euo pipefail
cd "$(dirname "$0")/../../.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
SEEDS=${1:-4}
STEPS=${2:-400}
# r3 roots by default (node/state_disk3_r3.tl; TL_D3_R3=0 roots through v2);
# the sections up to the r3 one run the v2 path (TL_D3_R3=0: kept layers,
# one root per block), the r3 section sets TL_D3_R3=1 itself, and one run
# without the knob must root through r3 and match
export TL_D3_R3=0
PASS=0
FAIL=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }

nice sh tests/node/state_disk/build.sh full "$W/sf" > /dev/null
nice sh tests/node/state_disk/build.sh disk3 "$W/s3" > /dev/null
V2=1 nice sh scripts/harness/build-datadir.sh "$W/dt2" > /dev/null
sh src-tl/node/genesis.sh tests/store/vectors/tempo_dev.json - > "$W/g.lines"
P0=0x20c0000000000000000000000000000000000000
P1=0x20c0000000000000000000000000000000000001
FE=0xfeec000000000000000000000000000000000000
python3 -I tests/store/temposb_gen.py "$W/d1.bin" "$P0,$P1,$FE" 1500 --blocks-per-addr 2 --seed 7 --zero-every 7 --dup-every 11
TL_V2_PREIMAGES=1 TL_V2_BUCKET=16 "$W/dt2" import "$W/a.v2" "$W/d1.bin" < "$W/g.lines" > "$W/imp2.out"
TL_V2_BUCKET=16 "$W/dt2" import "$W/n.v2" "$W/d1.bin" < "$W/g.lines" > /dev/null
ROOT2=$(sed -n 's/.* root=0x\([0-9a-f]*\).*/\1/p' "$W/imp2.out" | head -1)
# full mode loads the dump itself (prestate_bloat_file): its start root
# is the v2 import's
ROOT=$(sed -n 's/^G //p' <("$W/sf" 1 1 0 16 "$W/d1.bin" 1 < "$W/g.lines"))
[ -n "$ROOT" ] && [ "$ROOT" = "$ROOT2" ] && ok "full mode from the dump and the v2 import: the same root" || bad "roots: full mode $ROOT v2 import $ROOT2"

cmp_runs() { # tag full.out disk.out
  if [ "$(grep -c '^[RC] ' "$2")" -gt 0 ] && diff <(grep '^[GERC] ' "$2") <(grep '^[GERC] ' "$3") > "$W/diff"; then
    ok "$1: $(grep -c '^R ' "$2") roots, $(grep -c '^C ' "$2") commits alike"
  else
    bad "$1: full and disk3 differ: $(head -3 "$W/diff" | tr '\n' ' ')"
  fi
}
# the pipelined phase (W3): see the header. The driver's arguments 9
# (pipe 1) and 11 (stray roots every 3rd pipeline block)
r3s() { grep '^r3 ' "$1" | tail -1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
stx() { grep '^stx ' "$1" | tail -1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
# the driver's "K <n>" line (the r3 report may come between K and n)
kfin() { awk '/^K / { if ($2 ~ /^[0-9]+$/) { print $2; exit } kp = 1; next } kp == 1 && /^[0-9]+$/ { print $1; exit }' "$1"; }
PA="1 0 0 1 0 3"
pipe_runs() {
  for s in $(seq 1 "$SEEDS"); do
    # shellcheck disable=SC2086
    "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" $PA < "$W/g.lines" > "$W/pf.out" || bad "pipe seed $s: full run exit $?"
    for R in 0 1 4; do
      cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
      rp=0
      # shellcheck disable=SC2086
      TL_PIPE=1 TL_D3_R3=1 TL_D3_R3_W=$R "$W/s3" "$STEPS" "$s" 0 16 "$W/p.v2" $PA < "$W/g.lines" > "$W/pd.out" 2>&1 || rp=$?
      t="pipe R=$R seed $s"
      if [ "$rp" = 0 ]; then cmp_runs "$t" "$W/pf.out" "$W/pd.out"; else bad "$t: exit $rp: $(grep -m1 'state_disk3' "$W/pd.out")"; fi
      # P deferred refused attached kept settled dropped waited
      read -r _ pdef _ patt pkept pset _ _ <<< "$(grep '^P ' "$W/pd.out" | head -1)"
      k=$(kfin "$W/pd.out")
      if [ -n "${pdef:-}" ] && [ "$pdef" -ge 25 ] && [ "$patt" -ge 20 ] && [ "$pkept" -ge 20 ] && [ "$pset" -ge 1 ] && [ -n "$k" ] && [ "$k" -ge 30 ]; then
        ok "$t: $pdef deferred, $patt attached, $pkept kept at the attach, $pset settled early, $k of 48 finalized from kept layers"
      else bad "$t: counters $(grep '^P ' "$W/pd.out") K $k"; fi
    done
  done
  "$W/sf" "$STEPS" 2 0 16 "$W/d1.bin" $PA < "$W/g.lines" > "$W/pf.out" || :
  for e in "TL_D3_R3_W=2 TL_D3_R3_EPOCH=1" "TL_D3_R3_W=1 TL_D3_MERGE_K=1 TL_V2_RECHECK=1" "TL_D3_R3_W=2 TL_V3_RT_MIB=1" "TL_D3_R3=0"; do
    cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
    rp=0
    # shellcheck disable=SC2086
    env TL_PIPE=1 TL_D3_R3=1 $e "$W/s3" "$STEPS" 2 0 16 "$W/p.v2" $PA < "$W/g.lines" > "$W/pd.out" 2>&1 || rp=$?
    read -r _ pdef _ _ _ _ _ _ <<< "$(grep '^P ' "$W/pd.out" | head -1)"
    if [ "$rp" != 0 ]; then bad "pipe $e: exit $rp: $(grep -m1 'state_disk3' "$W/pd.out")"
    elif [ "$e" = TL_D3_R3=0 ] && [ "${pdef:-x}" != 0 ]; then bad "pipe $e: $pdef deferred (v2's roots defer nothing)"
    elif [ "$e" != TL_D3_R3=0 ] && [ "${pdef:-0}" -lt 25 ]; then bad "pipe $e: only ${pdef:-0} deferred"
    else cmp_runs "pipe $e (${pdef:-0} deferred, $(r3s "$W/pd.out" restarts || :) restarts, $(grep -c '^state_disk3: evicted ' "$W/pd.out" || :) evictions)" "$W/pf.out" "$W/pd.out"; fi
  done
  # canaries: 1 the keep at an attach stages the slot with the open block
  # over it shown (the open block's values of keys both wrote kept as the
  # slot's: a merge's root check, exit 116, or the reopen's replay of the
  # WAL with v2's roots, exit 94, fails; the next block's commit heals the
  # state, so only those see it), 2 the 5th root taken off by a bit; each
  # caught in some of seeds 1-3
  for c in 1 2; do
    caught=0
    for s in 1 2 3; do
      # shellcheck disable=SC2086
      "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" $PA < "$W/g.lines" > "$W/pf.out" || :
      cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
      rp=0; ro=0
      # shellcheck disable=SC2086
      TL_PIPE=1 TL_D3_R3=1 TL_D3_R3_W=2 TL_D3P_CANARY=$c "$W/s3" "$STEPS" "$s" 0 16 "$W/p.v2" $PA < "$W/g.lines" > "$W/pd.out" 2>&1 || rp=$?
      "$W/s3" "$STEPS" 99 0 16 "$W/p.v2" 1 < "$W/g.lines" > "$W/po.out" 2>&1 || ro=$?
      if [ "$rp/$ro" != 0/0 ] || ! diff <(grep '^[GERC] ' "$W/pf.out") <(grep '^[GERC] ' "$W/pd.out") > /dev/null; then caught=$((caught + 1)); fi
    done
    [ "$caught" -ge 1 ] && ok "pipe canary $c caught in $caught of 3 seeds" || bad "pipe canary $c not caught"
  done
  for ms in 200 600; do
    cp --sparse=always "$W/a.v2" "$W/pk.v2"; rm -f "$W/pk.v2.wal"
    # shellcheck disable=SC2086
    TL_PIPE=1 TL_D3_R3=1 TL_D3_R3_W=2 "$W/s3" "$STEPS" 3 0 16 "$W/pk.v2" $PA < "$W/g.lines" > /dev/null 2>&1 & kp=$!
    sleep "0.$(printf '%03d' "$ms")"; kill -9 "$kp" 2>/dev/null || :; wait "$kp" 2>/dev/null || :
    # shellcheck disable=SC2086
    "$W/sf" "$STEPS" 3 0 16 "$W/d1.bin" $PA < "$W/g.lines" > "$W/pf.out" || :
    rk=0
    # shellcheck disable=SC2086
    TL_PIPE=1 TL_D3_R3=1 TL_D3_R3_W=2 "$W/s3" "$STEPS" 99 0 16 "$W/pk.v2" $PA < "$W/g.lines" > "$W/pk.out" 2>&1 || rk=$?
    g=$(sed -n 's/^G //p' "$W/pk.out")
    if [ "$rk" = 0 ] && [ -n "$g" ] && { [ "$g" = "$ROOT" ] || grep -q "^C [0-9]* $g\$" "$W/pf.out" || grep -q "^R [Zzyw] [0-9]* $g " "$W/pf.out"; }; then
      ok "pipe: killed at $ms ms, reopened at a commit and passes pipelined"
    else bad "pipe: killed at $ms ms, reopen exit $rk root $g: $(head -c 200 "$W/pk.out" | tr '\n' ' ')"; fi
  done
}
# the forked build child (node/state_disk3_kid.tl, driven by
# src-tl/tests/d3c_front.tl): with TL_D3C_T=1, half the random phase's
# blocks opened on a sealed block 1-3 pending slots above the head are
# executed by a child forked on the position, as a forked reader with the
# path's writes preloaded as its overlay's base (the stager's ring entries
# for the kept slots at its bottom, an export for the rest), and the
# validator loads the child's write set (ovl_load) and roots and seals it
# as its own: every G, E, R and C line alike with full mode, with v2's
# roots, r3 inline, the stager at 1 worker and at 2 with a 1 MiB budget,
# some blocks loaded, ring entries handed with the stager, and no child
# exit but 0, 81 (the ring moved) or 82 (a has_storage it cannot answer),
# so no child reached the table's writes (92) or r3's stream (100). With
# TL_D3C_T=2, watchers: a child reads every key the workload can touch at
# P in rounds while the validator goes on (its path's commits, evictions,
# drops; a commit off its path kills it first), each read equal to the
# validator's at P before the fork: some ok, none bad. Canaries: no base
# (TL_D3C_CAN=1) differs, and its watchers read bad; the base's wipes
# dropped (2) differs in some seed; the ring moved under the copy (3) makes
# every child with ring entries stop (81) and the run stays alike; a child
# that writes the table (4) stops with 92 and one that reaches r3's stream
# (5) with 100. KID_ONLY=1: only these.
kidv() { grep "^$2 " "$1" | tail -1 | tr ' ' '\n' | sed -n "s/^$3=//p"; }
kid_one() { # tag full.out mode env...
  local tag=$1 t=$3; shift 3
  cp --sparse=always "$W/a.v2" "$W/k.v2"; rm -f "$W/k.v2.wal"
  local rk=0
  env TL_D3C_T="$t" "$@" "$W/s3" "$STEPS" "$KS" 0 16 "$W/k.v2" 1 < "$W/g.lines" > "$W/kd.out" 2>&1 || rk=$?
  if [ "$rk" != 0 ]; then bad "$tag: exit $rk: $(grep -m1 'state_disk3\|v3_rt' "$W/kd.out")"; return 1; fi
  return 0
}
kid_runs() {
  for KS in $(seq 1 "$SEEDS"); do
    "$W/sf" "$STEPS" "$KS" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/kf.out" || bad "kid seed $KS: full run exit $?"
    for e in "TL_D3_R3=0" "TL_D3_R3=1 TL_D3_R3_W=0" "TL_D3_R3=1 TL_D3_R3_W=1 TL_D3_STX=1" "TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_V3_RT_MIB=1 TL_D3X_RING=0 TL_D3X_PUNCH=1"; do
      t="kid seed $KS $e"
      # shellcheck disable=SC2086
      if kid_one "$t" "$W/kf.out" 1 $e; then
        lo=$(kidv "$W/kd.out" kid loaded); ot=$(kidv "$W/kd.out" kid other); rg=$(kidv "$W/kd.out" kid ring)
        if [ "${lo:-0}" -ge 10 ] && [ "$ot" = 0 ] && { [ "${e#*STX}" = "$e" ] || [ "${rg:-0}" -ge 1 ]; }; then
          cmp_runs "$t: $lo blocks built by children and loaded, $rg ring slots, $(kidv "$W/kd.out" kid hs) has_storage stops, $(kidv "$W/kd.out" kid folded_a)/$(kidv "$W/kd.out" kid folded_s) reads folded" "$W/kf.out" "$W/kd.out"
        else bad "$t: $(grep '^kid ' "$W/kd.out")"; fi
      fi
      t="kid watchers seed $KS $e"
      # shellcheck disable=SC2086
      if kid_one "$t" "$W/kf.out" 2 $e; then
        wo=$(kidv "$W/kd.out" watch ok); wb=$(kidv "$W/kd.out" watch bad); wt=$(kidv "$W/kd.out" watch other)
        if [ "${wo:-0}" -ge 1 ] && [ "$wb" = 0 ] && [ "$wt" = 0 ]; then
          cmp_runs "$t: $wo watched alike ($(kidv "$W/kd.out" watch path_commits) path commits under them), $(kidv "$W/kd.out" watch killed) killed by a commit off the path" "$W/kf.out" "$W/kd.out"
        else bad "$t: $(grep '^watch ' "$W/kd.out")"; fi
      fi
    done
  done
  # canaries over seeds 1-3
  local c1=0 c1w=0 c2=0 c6=0 c7=0
  for KS in 1 2 3; do
    "$W/sf" "$STEPS" "$KS" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/kf.out" || :
    if kid_one "kid canary 1 seed $KS" "$W/kf.out" 1 TL_D3C_CAN=1; then
      diff <(grep '^[GERC] ' "$W/kf.out") <(grep '^[GERC] ' "$W/kd.out") > /dev/null || c1=$((c1 + 1))
    fi
    if kid_one "kid canary 1 watchers seed $KS" "$W/kf.out" 2 TL_D3C_CAN=1; then
      [ "$(kidv "$W/kd.out" watch bad)" -ge 1 ] && c1w=$((c1w + 1))
    fi
    if kid_one "kid canary 2 seed $KS" "$W/kf.out" 1 TL_D3C_CAN=2; then
      diff <(grep '^[GERC] ' "$W/kf.out") <(grep '^[GERC] ' "$W/kd.out") > /dev/null || c2=$((c2 + 1))
    fi
    # the fold (node/state_disk3_kid.tl d3c_fold) puts a wrong value: caught
    if kid_one "kid canary 6 seed $KS" "$W/kf.out" 1 TL_D3C_CAN=6 TL_V3_RT_MIB=1; then
      diff <(grep '^[GERC] ' "$W/kf.out") <(grep '^[GERC] ' "$W/kd.out") > /dev/null || c6=$((c6 + 1))
    fi
    # a child's write takes a slot handle that is stale or another key's
    # (node/state_disk3_rd.tl d3r_hrec): caught
    if kid_one "kid canary 7 seed $KS" "$W/kf.out" 1 TL_D3C_CAN=7; then
      diff <(grep '^[GERC] ' "$W/kf.out") <(grep '^[GERC] ' "$W/kd.out") > /dev/null || c7=$((c7 + 1))
    fi
  done
  [ "$c6" -ge 1 ] && ok "kid: a folded read off by a bit caught in $c6 of 3 seeds" || bad "kid: the fold canary not caught"
  [ "$c7" -ge 1 ] && ok "kid: a write taking a stale or another key's handle caught in $c7 of 3 seeds" || bad "kid: the handle canary not caught"
  [ "$c1" -ge 1 ] && ok "kid: no base preloaded caught in $c1 of 3 seeds" || bad "kid: the no-base canary not caught"
  [ "$c1w" -ge 1 ] && ok "kid: no base preloaded read bad by watchers in $c1w of 3 seeds" || bad "kid: the no-base canary not caught by watchers"
  [ "$c2" -ge 1 ] && ok "kid: the base's wipes dropped caught in $c2 of 3 seeds" || bad "kid: the dropped-wipe canary not caught"
  KS=1
  "$W/sf" "$STEPS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/kf.out" || :
  if kid_one "kid canary 3" "$W/kf.out" 1 TL_D3_R3=1 TL_D3_R3_W=1 TL_D3_STX=1 TL_D3C_CAN=3; then
    mv=$(kidv "$W/kd.out" kid moved); ot=$(kidv "$W/kd.out" kid other); lo=$(kidv "$W/kd.out" kid loaded); rg=$(kidv "$W/kd.out" kid ring)
    if [ "${mv:-0}" -ge 1 ] && [ "$ot" = 0 ] && [ "$rg" = 0 ] && [ "${lo:-0}" -ge 1 ]; then
      cmp_runs "kid: the ring moved under the copy: $mv children stopped (81), $lo without ring entries loaded" "$W/kf.out" "$W/kd.out"
    else bad "kid canary 3: $(grep '^kid ' "$W/kd.out")"; fi
  fi
  for cs in "4 92 TL_D3_R3=0" "5 100 TL_D3_R3=1 TL_D3_R3_W=1"; do
    read -r c code e <<< "$cs"
    # shellcheck disable=SC2086
    if kid_one "kid canary $c" "$W/kf.out" 1 TL_D3C_CAN=$c $e; then
      lo=$(kidv "$W/kd.out" kid loaded); la=$(kidv "$W/kd.out" kid last); ot=$(kidv "$W/kd.out" kid other)
      if [ "$lo" = 0 ] && [ "${ot:-0}" -ge 1 ] && [ "$la" = "$code" ]; then
        cmp_runs "kid: a child stopped by canary $c exits $code ($ot of them)" "$W/kf.out" "$W/kd.out"
      else bad "kid canary $c: $(grep '^kid ' "$W/kd.out")"; fi
    fi
  done
}
# verifier workers (W1, node/state_disk3_par.tl, driven by
# src-tl/tests/d3w_front.tl): N = 2..4 forked workers read every key the
# workload can touch through their base (the stager's ring entries of the
# kept slots at the path's bottom, the rest of the path and the open
# block's writes exported) on blocks 1-3 pending slots above the head,
# each read checked against the validator's value at that position:
# TL_D3W_T=1 the validator waits and loads worker 0's execution of the
# block (every G, E, R and C line alike with full mode); 2 watchers that
# read in rounds while the validator goes on (path commits, evictions,
# drops; a commit off the path kills them first); 3 persistent workers
# forked once, taking a hand per job (d3w_begin / d3w_end) while the
# validator goes on. With v2's roots, the stager at 1 worker and at 2 with
# a 1 MiB budget: some alike, none bad, no exit but 0, 78, 81, 82 or a
# kill by a commit off the path (so none reached the table's writes, 92,
# or r3's stream, 100), ring hands with the stager. Canaries: no base
# (TL_D3W_CAN=1) and the base's wipes dropped (2) read bad in some seed,
# the ring moved under the reads (3) stops workers with ring entries (81)
# or refuses their begin, a worker that writes the table (4) stops with 92
# and one that reaches r3's stream (5) with 100. A second claim of one
# token does not compile (bugrev/d3w_claim_twice). PAR_ONLY=1: only these.
parv() { grep "^par " "$1" | tail -1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
par_one() { # tag mode env...: the run into $W/pw.out, 0 when it exited 0
  local tag=$1 m=$2; shift 2
  cp --sparse=always "$W/a.v2" "$W/w.v2"; rm -f "$W/w.v2.wal"
  local rk=0
  env TL_D3W_T="$m" "$@" "$W/s3" "$STEPS" "$KS" 0 16 "$W/w.v2" 1 < "$W/g.lines" > "$W/pw.out" 2>&1 || rk=$?
  if [ "$rk" != 0 ]; then bad "$tag: exit $rk: $(grep -m1 'state_disk3\|v3_rt\|^par ' "$W/pw.out")"; return 1; fi
  return 0
}
par_runs() {
  for KS in $(seq 1 "$SEEDS"); do
    "$W/sf" "$STEPS" "$KS" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/kf.out" || bad "par seed $KS: full run exit $?"
    for e in "TL_D3_R3=0" "TL_D3_R3=1 TL_D3_R3_W=1 TL_D3_STX=1" "TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_V3_RT_MIB=1"; do
      for m in 1 2 3; do
        t="par mode $m seed $KS $e"
        # shellcheck disable=SC2086
        if par_one "$t" "$m" $e; then
          o=$(parv "$W/pw.out" ok); b=$(parv "$W/pw.out" bad); x=$(parv "$W/pw.out" other); lo=$(parv "$W/pw.out" loaded); rh=$(parv "$W/pw.out" ring_hands)
          if [ "${o:-0}" -ge 1 ] && [ "$b" = 0 ] && [ "$x" = 0 ] && { [ "$m" != 1 ] || [ "${lo:-0}" -ge 1 ]; } && { [ "${e#*STX}" = "$e" ] || [ "${rh:-0}" -ge 1 ]; }; then
            cmp_runs "$t: $o read alike ($lo loaded, $(parv "$W/pw.out" hands) hands, $rh with ring entries, $(parv "$W/pw.out" path_commits) path commits under them, $(parv "$W/pw.out" killed) killed, $(parv "$W/pw.out" void) void, $(parv "$W/pw.out" moved) moved, $(parv "$W/pw.out" hs) has_storage stops)" "$W/kf.out" "$W/pw.out"
          else bad "$t: $(grep '^par ' "$W/pw.out")"; fi
        fi
      done
    done
  done
  # canaries: no base, the base's wipes dropped (bad in some seed of 1-3)
  local c
  for c in 1 2; do
    for m in 2 3; do
      local caught=0
      for KS in 1 2 3; do
        # shellcheck disable=SC2086
        par_one "par canary $c mode $m seed $KS" "$m" TL_D3W_CAN=$c TL_D3_R3=0 > /dev/null || :
        [ "$(parv "$W/pw.out" bad)" -ge 1 ] 2> /dev/null && caught=$((caught + 1))
      done
      [ "$caught" -ge 1 ] && ok "par: canary $c caught by mode $m in $caught of 3 seeds" || bad "par: canary $c not caught by mode $m"
    done
  done
  KS=1
  "$W/sf" "$STEPS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/kf.out" || :
  for m in 1 3; do
    if par_one "par canary 3 mode $m" "$m" TL_D3_R3=1 TL_D3_R3_W=1 TL_D3_STX=1 TL_D3W_CAN=3; then
      mv=$(parv "$W/pw.out" moved); x=$(parv "$W/pw.out" other); b=$(parv "$W/pw.out" bad)
      if [ "${mv:-0}" -ge 1 ] && [ "$x" = 0 ] && [ "$b" = 0 ]; then
        cmp_runs "par: the ring moved under the reads: $mv workers stopped or refused (mode $m)" "$W/kf.out" "$W/pw.out"
      else bad "par canary 3 mode $m: $(grep '^par ' "$W/pw.out")"; fi
    fi
  done
  for cs in "4 92 TL_D3_R3=0" "5 100 TL_D3_R3=1 TL_D3_R3_W=1"; do
    read -r c code e <<< "$cs"
    # shellcheck disable=SC2086
    if par_one "par canary $c" 1 TL_D3W_CAN=$c $e; then
      o=$(parv "$W/pw.out" ok); la=$(parv "$W/pw.out" last); x=$(parv "$W/pw.out" other)
      if [ "$o" = 0 ] && [ "${x:-0}" -ge 1 ] && [ "$la" = "$code" ]; then
        cmp_runs "par: workers stopped by canary $c exit $code ($x of them)" "$W/kf.out" "$W/pw.out"
      else bad "par canary $c: $(grep '^par ' "$W/pw.out")"; fi
    fi
  done
}
if [ -n "${PAR_ONLY:-}" ]; then
  par_runs
  echo "state_disk3: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  exit
fi
# r3 restarted under the stager past its memory budget (docs/engine/r3_bound.md;
# TL_D3_R3_XU: a budget of 64 live units, so restarts come every few blocks;
# TL_D3X_SLOW=2: the stager waits 2 ms before each entry, so entries wait in
# the ring at a restart): the validator stops the workers, the stager merges
# its layers and forks the new ones, the published entries from its point
# stream in. At 1 and 2 workers every G, E, R and C line alike, at least one
# restart and one record caught up; at 2 workers with a merge forked after
# every block too (TL_D3_MERGE_K=1), so a merge is in flight at most
# restarts (the stager adopts it before its own: bugrev/d3x_r3_merge_inflight).
# No old worker left unreaped at a fork (unreaped=0: a pid the stager forgets
# stays a zombie, and enough of them stop fork: bugrev/d3x_r3_zombie).
# Canaries: the catch-up streams nothing (TL_D3S_XCAN=1) or starts one entry
# late (TL_D3S_XCAN=2): caught. The same with TL_D3X_SETTLE=stream (the
# stager forks the workers over its pages as they are and the validator
# streams the finalized layers above them first), where a merge in flight
# goes on beside the restart, and its canary (TL_D3S_XCAN=4: the newest
# layer not streamed) caught too. One stream run with TL_D3X_LOG=1 prints
# the stager's X lines (an entry's, a merge's, a settle's), at least one
# for each merge and settle the last stx line counts (the run goes on
# after it). XREST_ONLY=1: only these.
xrest_one() { # tag env...
  local t=$1; shift
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  env TL_D3_R3=1 TL_D3_STX=1 TL_D3_R3_XU=64 TL_D3X_SLOW=2 "$@" "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  xr=$(stx "$W/x.out" xrest || :)
  xc=$(stx "$W/x.out" xcat || :)
  xu=$(stx "$W/x.out" unreaped || :)
  if [ "$rx" = 0 ] && [ "${xr:-0}" -ge 1 ] && [ "${xc:-0}" -ge 1 ] && [ "$xu" = 0 ]; then cmp_runs "$t seed $s ($xr restarts, $xc records caught up, $(stx "$W/x.out" taken) taken)" "$W/f.out" "$W/x.out"
  else bad "$t seed $s: exit $rx restarts ${xr:-none} caught up ${xc:-none} unreaped ${xu:-none} $(grep -m1 'state_disk3' "$W/x.out" || :)"; fi
}
# r3's eviction under the stager (store/r3.tl r3_evict, node/state_disk3_r3.tl
# d3s_evict; docs/engine/r3_bound.md "Eviction"): TL_D3_R3_EVICT=1 with
# TL_D3_R3_EVALL=1 (at every generation the stager publishes) and merges
# after every block (TL_D3_MERGE_K=1), so each worker moves its view to the
# newest generation and frees the storage tries untouched since the close of
# the block its pages hold, many times a run: at 1, 2 and 4 workers every
# G, E, R and C line alike, evictions asked, tries freed and none refused.
# Canary TL_D3_R3_EVCAN=1 (the newest close named instead of the
# generation's) must be caught. EVICT_ONLY=1: only these.
evict_one() { # tag env...
  local t=$1; shift
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  env TL_D3_R3=1 TL_D3_STX=1 TL_D3_R3_EVICT=1 TL_D3_R3_EVALL=1 TL_D3_MERGE_K=1 "$@" "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  el=$(grep '^state_disk3: r3 evictions ' "$W/x.out" | tail -1 || :)
  en=$(echo "$el" | awk '{print $4}'); et=$(echo "$el" | awk '{print $6}'); ef=$(echo "$el" | awk '{print $8}')
}
evict_runs() {
  for R in 1 2 4; do
    for s in 1 2; do
      evict_one "stager eviction R=$R" TL_D3_R3_W=$R
      if [ "$rx" = 0 ] && [ "${en:-0}" -ge 1 ] && [ "${et:-0}" -ge 1 ] && [ "${ef:-1}" = 0 ]; then cmp_runs "stager eviction R=$R seed $s ($en evictions, $et tries freed)" "$W/f.out" "$W/x.out"
      else bad "stager eviction R=$R seed $s: exit $rx evictions ${en:-none} tries ${et:-none} refused ${ef:-none} $(grep -m1 'state_disk3: r3 failed' "$W/x.out" || :)"; fi
    done
  done
  caught=0
  for s in 1 2 3; do
    evict_one "stager eviction canary" TL_D3_R3_W=2 TL_D3_R3_EVCAN=1
    if [ "$rx" != 0 ] || ! diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/x.out") > /dev/null; then caught=$((caught + 1)); fi
  done
  if [ "$caught" -ge 1 ]; then ok "stager eviction canary (the newest close named) caught in $caught of 3 seeds"; else bad "stager eviction canary not caught"; fi
}
xrest_runs() {
  for R in 1 2; do
    for s in 1 2; do
      xrest_one "stager restart R=$R" TL_D3_R3_W=$R
    done
  done
  for s in 1 2; do
    xrest_one "stager restart R=2 TL_D3_MERGE_K=1" TL_D3_R3_W=2 TL_D3_MERGE_K=1 TL_V2_RECHECK=1
  done
  for R in 1 2; do
    for s in 1 2; do
      xrest_one "stager restart stream R=$R" TL_D3_R3_W=$R TL_D3X_SETTLE=stream
    done
  done
  for s in 1 2; do
    xrest_one "stager restart stream R=2 TL_D3_MERGE_K=1" TL_D3_R3_W=2 TL_D3_MERGE_K=1 TL_V2_RECHECK=1 TL_D3X_SETTLE=stream
  done
  s=1
  xrest_one "stager restart stream R=2 TL_D3X_LOG=1" TL_D3_R3_W=2 TL_D3X_SETTLE=stream TL_D3X_LOG=1
  xm=$(stx "$W/x.out" merges || :)
  xs=$(stx "$W/x.out" settles || :)
  if grep -q '^X n=[0-9]* q=[0-9]* lag=[0-9]* fin_us=[0-9]* gap_us=[0-9]* ad_us=[0-9]* w=[0-9]*$' "$W/x.out" && grep -q '^X settle q=[0-9]* wait_ms=[0-9]* merge_ms=0 k=[0-9]* mode=1 w=' "$W/x.out" && [ "${xs:-0}" -ge 1 ] && [ "$(grep -c '^X settle ' "$W/x.out")" -ge "$xs" ] && [ "$(grep -c '^X merge ' "$W/x.out")" -ge "${xm:-0}" ]; then ok "stager X lines: $(grep -c '^X n=' "$W/x.out") entries, $xm merges, $xs settles"
  else bad "stager X lines: merges ${xm:-none} settles ${xs:-none} $(grep -m2 '^X ' "$W/x.out" | tr '\n' ' ')"; fi
  for c in 1 2 4; do
    for mode in merge stream; do
      [ "$c" = 4 ] && [ "$mode" = merge ] && continue
      caught=0
      for s in 1 2 3; do
        "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
        cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
        rx=0
        TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_D3_R3_XU=64 TL_D3X_SLOW=2 TL_D3S_XCAN=$c TL_D3X_SETTLE=$mode "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
        if [ "$rx" != 0 ] || ! diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/x.out") > /dev/null; then caught=$((caught + 1)); fi
      done
      [ "$caught" -ge 1 ] && ok "stager restart canary $c ($mode) caught in $caught of 3 seeds" || bad "stager restart canary $c ($mode) not caught"
    done
  done
}
# The shared index (store/v2.tl v2sx_*; TL_V2_SHX, on by default): merging
# every block with the split mempool process reading, the validator's view
# takes most adopted generations from the stager's banks (inst) and the run
# stays alike; off, no bank and alike. Canaries: 1 a bank's directory record
# off by one (the validator refuses the bank, bad, and stays alike), 2 every
# entry's page off by one with no check (its reads meet wrong pages: the run
# fails or differs).
# TL_D3R_SXOWN=1 (the mempool process's slot reads no bank and the stager
# leaves it out of the bank rule): with the mempool process idle (no split
# prefetch: its slot stays at the open's generation), banks fill only with
# it (idle-own: banks published, at most one in ten skipped, as when the
# validator's own view lags on a loaded host; idle: counted only), busy
# alike too, and canary 3 (the mempool process installs banks all the
# same) caught by its miss check (exit) or a differing run.
# TL_V3_RT_POP=2 populates the account and slot slabs to their budgets at
# the open: alike, and the L line's pop_mib= past TL_V3_RT_POP=1's.
ltv() { grep '^state_disk3 L: ' "$1" | tail -1 | tr ' ' '\n' | sed -n "s/^$2=//p"; }
sxv() { grep '^v2sx ' "$1" | tail -1 | tr ' ' '
' | sed -n "s/^$2=//p"; }
sx_runs() {
"$W/sf" "$STEPS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
for c in 0 1 2 off idle idle-own own own3; do
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  e="TL_V2SX_CAN=$c"
  case $c in
  0) e="TL_V2SX_CAN=0 TL_D3_MEM=8" ;;
  off) e="TL_V2_SHX=0" ;;
  idle) e="TL_V3_PF_SPLIT=0" ;;
  idle-own) e="TL_V3_PF_SPLIT=0 TL_D3R_SXOWN=1" ;;
  own) e="TL_D3R_SXOWN=1" ;;
  own3) e="TL_D3R_SXOWN=1 TL_V2SX_CAN=3" ;;
  esac
  rx=0
  # shellcheck disable=SC2086
  env TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_D3_MERGE_K=1 TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_D3R_LAG=1 $e "$W/s3" "$STEPS" 1 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  same=0; diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/x.out") > /dev/null && [ "$(grep -c '^C ' "$W/f.out")" -gt 0 ] && same=1
  t="shared index $e: exit $rx, $(grep '^v2sx ' "$W/x.out" | tail -1 || :)"
  case $c in
  0) if [ "$rx" = 0 ] && [ "$same" = 1 ] && [ "$(sxv "$W/x.out" inst)" -ge 10 ] 2> /dev/null && [ "$(sxv "$W/x.out" bad)" = 0 ]; then ok "$t"; else bad "$t (alike $same)"; fi
    # the memory line's L line (TL_D3_MEM=8): the commits and the
    # validator's minor faults so far, both counted
    lc=$(ltv "$W/x.out" commits); lf=$(ltv "$W/x.out" minflt)
    if [ "${lc:-0}" -ge 1 ] 2> /dev/null && [ "${lf:-0}" -ge 1 ] 2> /dev/null && ltv "$W/x.out" majflt | grep -q '^[0-9][0-9]*$'; then ok "L line: commits=$lc minflt=$lf"; else bad "L line: $(grep '^state_disk3 L: ' "$W/x.out" | tail -1 || :)"; fi ;;
  1) if [ "$rx" = 0 ] && [ "$same" = 1 ] && [ "$(sxv "$W/x.out" bad)" -ge 1 ] 2> /dev/null && [ "$(sxv "$W/x.out" inst)" = 0 ]; then ok "$t (refused)"; else bad "$t (alike $same)"; fi ;;
  2) if [ "$rx" != 0 ] || [ "$same" = 0 ]; then ok "shared index canary 2 caught: exit $rx alike $same"; else bad "shared index canary 2 not caught: $t"; fi ;;
  off) if [ "$rx" = 0 ] && [ "$same" = 1 ] && ! grep -q '^v2sx ' "$W/x.out"; then ok "$t (alike, no bank)"; else bad "$t (alike $same)"; fi ;;
  idle) if [ "$rx" = 0 ] && [ "$same" = 1 ]; then ok "$t (alike)"; else bad "$t (alike $same)"; fi ;;
  idle-own|own) if [ "$rx" = 0 ] && [ "$same" = 1 ] && [ "$(sxv "$W/x.out" inst)" -ge 10 ] 2> /dev/null && [ "$(sxv "$W/x.out" pub)" -ge 20 ] 2> /dev/null && [ "$(( $(sxv "$W/x.out" skip) * 10 ))" -le "$(sxv "$W/x.out" pub)" ] 2> /dev/null && [ "$(sxv "$W/x.out" bad)" = 0 ]; then ok "$t (alike)"; else bad "$t (alike $same)"; fi ;;
  own3) if [ "$rx" != 0 ] || [ "$same" = 0 ]; then ok "shared index canary 3 caught: exit $rx alike $same"; else bad "shared index canary 3 not caught: $t"; fi ;;
  esac
done
# TL_V3_RT_POP=2 at a 512 MiB budget: the account and slot slabs present
# to their budgets at the open (pop_mib= on the L line well past the
# windows TL_V3_RT_POP=1 keeps), the runs alike
pm=""
for pp in 1 2; do
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  env TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_V3_RT_MIB=512 TL_V3_RT_POP=$pp TL_D3_MEM=8 "$W/s3" "$STEPS" 1 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  same=0; diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/x.out") > /dev/null && same=1
  pm="$pm $rx/$same/$(ltv "$W/x.out" pop_mib)"
done
set -- $pm
p1=$(echo "$1" | cut -d/ -f3); p2=$(echo "$2" | cut -d/ -f3)
if [ "$1" = "0/1/$p1" ] && [ "$2" = "0/1/$p2" ] && [ "$p2" -ge $((p1 + 300)) ] 2> /dev/null; then ok "record table populated to its budget: pop_mib $p1 -> $p2, alike"; else bad "record table populated to its budget: exit/alike/pop_mib$pm"; fi
}
if [ -n "${SX_ONLY:-}" ]; then
  sx_runs
  echo "state_disk3: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  exit
fi
if [ -n "${EVICT_ONLY:-}" ]; then
  evict_runs
  echo "state_disk3: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  exit
fi
if [ -n "${XREST_ONLY:-}" ]; then
  xrest_runs
  echo "state_disk3: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  exit
fi
if [ -n "${KID_ONLY:-}" ]; then
  kid_runs
  echo "state_disk3: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  exit
fi
if [ -n "${PIPE_ONLY:-}" ]; then
  pipe_runs
  echo "state_disk3: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  exit
fi
# the nonce runs with destroys (part b, below): the store with the ring
# (h.v2, d2.bin) made first; DESTROYS_ONLY=SEEDS runs only these, for those
# seeds (bugrev/d3h_owner_wipe), and NS is STEPS * 10 as there
destroy_runs() {
for s in "$@"; do
  cp --sparse=always "$W/h.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
  rf=0; rh=0
  "$W/sf" "$NS" "$s" 0 16 "$W/d2.bin" 1 2 400 < "$W/g.lines" > "$W/f.out" || rf=$?
  TL_V3_RT_MIB=1 TL_D3H_CHECK=1 "$W/s3" "$NS" "$s" 0 16 "$W/i.v2" 1 2 400 < "$W/g.lines" > "$W/h.out" || rh=$?
  if [ "$rf/$rh" = 0/0 ]; then cmp_runs "nonce seed $s with destroys ($(grep -c ' off 12' "$W/h.out" || :) off-12 lines)" "$W/f.out" "$W/h.out"
  else bad "nonce seed $s with destroys: exit full=$rf disk3=$rh: $(grep '^state_disk3: nonce' "$W/h.out" | tail -n 1)"; fi
done
}
if [ -n "${DESTROYS_ONLY:-}" ]; then
  NS=$((STEPS * 10))
  cp "$W/d1.bin" "$W/d2.bin"
  python3 -I tests/node/state_disk3/nonce_dump.py "$W/d2.bin" 400 3
  TL_V2_BUCKET=16 "$W/dt2" import "$W/h.v2" "$W/d2.bin" < "$W/g.lines" > /dev/null
  # shellcheck disable=SC2086
  destroy_runs $DESTROYS_ONLY
  echo "state_disk3: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  exit
fi
part() { [ -z "${PART:-}" ] || [ "$PART" = "$1" ]; }
# helpers more than one part uses
pfline() { grep '^state_disk3: pf blocks ' "$1" | tail -1; }
[ -n "${PART:-}" ] || pipe_runs

if part a; then
for s in $(seq 1 "$SEEDS"); do
  cp --sparse=always "$W/a.v2" "$W/b.v2"
  rf=0; rd=0
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || rf=$?
  "$W/s3" "$STEPS" "$s" 0 16 "$W/b.v2" 1 < "$W/g.lines" > "$W/d.out" || rd=$?
  if [ "$rf/$rd" = 0/0 ]; then ok "seed $s: both runs pass their own checks"; else bad "seed $s: exit full=$rf disk3=$rd"; fi
  [ "$(sed -n 's/^G //p' "$W/d.out")" = "$ROOT" ] && ok "seed $s: disk3 start root = store root" || bad "seed $s: disk3 start root"
  cmp_runs "seed $s" "$W/f.out" "$W/d.out"
  # one root per block: the pipeline phase's blocks finalized from the
  # batch v2 kept when they were sealed (all 48 in every seed run)
  k=$(sed -n 's/^K //p' "$W/d.out")
  [ -n "$k" ] && [ "$k" -ge 40 ] && ok "seed $s: $k of 48 pipelined blocks finalized from kept roots" || bad "seed $s: kept-root finalizations $k"
  # kills: the same run on a fresh copy (no WAL yet), killed with SIGKILL
  # once early (before its first merge, as a node stopped after a few
  # blocks) and once later; reopened, the store starts at the import's
  # root or one of this seed's commits and a second workload passes
  for ms in $(( (s * 397) % 250 + 40 )) $(( (s * 211) % 500 + 450 )); do
    cp --sparse=always "$W/a.v2" "$W/k.v2"; rm -f "$W/k.v2.wal"
    "$W/s3" "$STEPS" "$s" 0 16 "$W/k.v2" 1 < "$W/g.lines" > /dev/null 2>&1 & kp=$!
    sleep "0.$(printf '%03d' "$ms")"; kill -9 "$kp" 2>/dev/null || :; wait "$kp" 2>/dev/null || :
    rk=0
    "$W/s3" "$STEPS" 99 0 16 "$W/k.v2" 1 < "$W/g.lines" > "$W/k.out" 2>&1 || rk=$?
    g=$(sed -n 's/^G //p' "$W/k.out")
    # disk3 finalizes each block of a committed path on its own, so a kill
    # between them leaves the store at a sealed block's root (an R Z or R z
    # line) below the commit's
    if [ "$rk" = 0 ] && [ -n "$g" ] && { [ "$g" = "$ROOT" ] || grep -q "^C [0-9]* $g\$" "$W/f.out" || grep -q "^R [Zz] [0-9]* $g " "$W/f.out"; }; then
      ok "seed $s: killed at $ms ms, reopened at a commit and passes"
    else bad "seed $s: killed at $ms ms, reopen exit $rk root $g: $(head -c 200 "$W/k.out" | tr '\n' ' ')"; fi
  done
done

# eviction (store/v3_rt.tl v3t_evict, at commits over the budget): with a
# 1 MiB budget the runs stay alike, each seed evicts at least once, and the
# memory line (TL_D3_MEM=1: every idle pass) ends with the latest pass's
# pinned entries and the passes skipped
for s in 1 2; do
  cp --sparse=always "$W/a.v2" "$W/e.v2"; rm -f "$W/e.v2.wal"
  rf=0; re=0
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || rf=$?
  TL_D3_MEM=1 TL_V3_RT_MIB=1 "$W/s3" "$STEPS" "$s" 0 16 "$W/e.v2" 1 < "$W/g.lines" > "$W/e.out" || re=$?
  ne=$(grep -c '^state_disk3: evicted ' "$W/e.out" || :)
  nm=$(grep -cE '^state_disk3 mem: .* pinned [0-9]+ skipped [0-9]+$' "$W/e.out" || :)
  if [ "$rf/$re" = 0/0 ] && [ "$ne" -ge 1 ] && [ "$nm" -ge 1 ]; then cmp_runs "evict seed $s ($ne evictions, $nm memory lines)" "$W/f.out" "$W/e.out"
  else bad "evict seed $s: exit full=$rf disk3=$re, $ne evictions, $nm memory lines"; fi
done

# prefetch (node/state_disk3_pfb.tl, TL_V3_PF; src-tl/tests/d3pf_front.tl
# prefetches keys the workload uses before every block): alike with full
# mode, with the table's 1 MiB budget too; it fills entries, and the reads
# that miss at execution drop against the same run without it (TL_V3_PF=3
# only counts). A prefetch never changes a result, only when a read
# happens. The canary (TL_V3_PF=8: every prefetched slot filled zero, as if
# the store's value were dropped) must not pass: the reads use the entries
# the prefetch fills.
for s in 1 2; do
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  for mib in 0 1; do
    for pf in 3 2; do
      cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
      rp=0
      if [ "$mib" = 1 ]; then
        TL_V3_PF=$pf TL_V3_RT_MIB=1 "$W/s3" "$STEPS" "$s" 0 16 "$W/p.v2" 1 < "$W/g.lines" > "$W/p$pf.out" || rp=$?
      else
        TL_V3_PF=$pf "$W/s3" "$STEPS" "$s" 0 16 "$W/p.v2" 1 < "$W/g.lines" > "$W/p$pf.out" || rp=$?
      fi
      [ "$rp" = 0 ] || bad "prefetch seed $s mib $mib TL_V3_PF=$pf: exit $rp"
    done
    cmp_runs "prefetch seed $s mib $mib" "$W/f.out" "$W/p2.out"
    l3=$(pfline "$W/p3.out"); l2=$(pfline "$W/p2.out")
    # "... filled a/s FA/FS misses a/s MA/MS ..."
    fill=$(echo "$l2" | sed -n 's/.* filled a\/s \([0-9]*\)\/\([0-9]*\) .*/\1 \2/p')
    m2=$(echo "$l2" | sed -n 's/.* misses a\/s \([0-9]*\)\/\([0-9]*\) .*/\1 \2/p')
    m3=$(echo "$l3" | sed -n 's/.* misses a\/s \([0-9]*\)\/\([0-9]*\) .*/\1 \2/p')
    set -- $fill $m2 $m3 0 0 0 0 0 0
    if [ -n "$fill" ] && [ $(($1 + $2)) -gt 0 ] && [ $(($3 + $4)) -lt $(($5 + $6)) ]; then
      ok "prefetch seed $s mib $mib: filled a/s $1/$2, misses a/s $3/$4 (without: $5/$6)"
    else bad "prefetch seed $s mib $mib: counters [$l2] vs [$l3]"; fi
  done
done
cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
rc8=0
TL_V3_PF=8 "$W/s3" "$STEPS" 1 0 16 "$W/p.v2" 1 < "$W/g.lines" > "$W/p8.out" 2>&1 || rc8=$?
"$W/sf" "$STEPS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
if [ "$rc8" != 0 ] || ! diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/p8.out") > /dev/null; then
  ok "prefetch canary (slots filled zero) caught: exit $rc8"
else bad "prefetch canary not caught"; fi

# admission's prefetch (TL_SPLITVAL=1 maps the side table, store/v3_pf.tl;
# TL_V3_PF_SPLIT=1: src-tl/tests/d3pf_front.tl forks a child that reads as
# the split mempool process does, st_fork_rd 3, and before every block
# reads the keys that block's draw names ahead into the side table,
# node/state_disk3_pfb.tl's d3pf_admit_list): alike with full mode, with
# the block's batch asking the side table first (TL_V3_PF_BLK=1: its keys
# answered there need no read) or no batch at all (0: the execution-time
# misses ask it), with the 1 MiB budget too. The side table must answer
# (side batch, or side a/s at execution) and the store reads at execution
# (store a/s) drop against TL_V3_PF=3's. The canary (TL_V3_PF=9: the side table's rule
# not applied, entries of older views taken) must not pass in every seed.
for s in 1 2; do
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
  TL_V3_PF=3 "$W/s3" "$STEPS" "$s" 0 16 "$W/p.v2" 1 < "$W/g.lines" > "$W/p3.out" || :
  m3=$(pfline "$W/p3.out" | sed -n 's/.* store a\/s \([0-9]*\)\/\([0-9]*\).*/\1 \2/p')
  for blk in 1 0; do
    for mib in 0 1; do
      cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
      rp=0
      if [ "$mib" = 1 ]; then
        TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_V3_PF_BLK=$blk TL_V3_RT_MIB=1 "$W/s3" "$STEPS" "$s" 0 16 "$W/p.v2" 1 < "$W/g.lines" > "$W/ps.out" || rp=$?
      else
        TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_V3_PF_BLK=$blk "$W/s3" "$STEPS" "$s" 0 16 "$W/p.v2" 1 < "$W/g.lines" > "$W/ps.out" || rp=$?
      fi
      t="admission prefetch seed $s blk $blk mib $mib"
      [ "$rp" = 0 ] || bad "$t: exit $rp"
      cmp_runs "$t" "$W/f.out" "$W/ps.out"
      l=$(pfline "$W/ps.out")
      # "... store a/s SA/SS side a/s XA/XS side batch B batch reads R ..."
      v=$(echo "$l" | sed -n 's/.* store a\/s \([0-9]*\)\/\([0-9]*\) side a\/s \([0-9]*\)\/\([0-9]*\) side batch \([0-9]*\) batch reads \([0-9]*\) .*/\1 \2 \3 \4 \5 \6/p')
      set -- ${v:-x x x x x x} ${m3:-x x}
      if [ "$1" != x ] && [ "$7" != x ] && grep -q '^state_disk3: adm pf txs ' "$W/ps.out" && [ $(($3 + $4 + $5)) -gt 0 ] && [ $(($1 + $2)) -lt $(($7 + $8)) ]; then
        ok "$t: side a/s $3/$4, side batch $5, batch reads $6, store reads at execution $1/$2 (without: $7/$8)"
      else bad "$t: counters [$l] vs misses [$m3]"; fi
    done
  done
done
caught=0
for s in 1 2 3; do
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
  rc9=0
  TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=9 TL_V3_RT_MIB=1 "$W/s3" "$STEPS" "$s" 0 16 "$W/p.v2" 1 < "$W/g.lines" > "$W/p9.out" 2>&1 || rc9=$?
  if [ "$rc9" != 0 ] || ! diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/p9.out") > /dev/null; then caught=$((caught + 1)); fi
done
[ "$caught" -ge 1 ] && ok "admission prefetch canary (the side table's rule not applied) caught in $caught of 3 seeds" || bad "admission prefetch canary not caught"

# restart: the last disk3 run's store holds its last commit; reopened, it
# starts there and a second workload passes the run's own checks (the
# store's root after every commit the head's)
LAST=$(grep '^C ' "$W/d.out" | tail -1 | awk '{ print $3 }')
r2=0
"$W/s3" "$STEPS" 99 0 16 "$W/b.v2" 1 < "$W/g.lines" > "$W/d2.out" || r2=$?
[ "$(sed -n 's/^G //p' "$W/d2.out")" = "$LAST" ] && ok "restart: reopened v2 store root = last commit" || bad "restart: reopened root $(sed -n 's/^G //p' "$W/d2.out") want $LAST"
if [ "$r2" = 0 ]; then ok "restart: the second workload passes"; else bad "restart: exit disk3=$r2"; fi

# no preimages: alike, or exit 97 at a storage check that needs them
for s in 1 2; do
  cp --sparse=always "$W/n.v2" "$W/c.v2"
  rf=0; rn=0
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || rf=$?
  "$W/s3" "$STEPS" "$s" 0 16 "$W/c.v2" 1 < "$W/g.lines" > "$W/n.out" || rn=$?
  if [ "$rn" = 97 ] && grep -q '^state_disk3: a storage check needs slot preimages' "$W/n.out"; then
    # every line before the stop is full mode's
    k=$(grep -c '^[GRC] ' "$W/n.out" || :)
    if diff <(grep '^[GERC] ' "$W/n.out") <(grep '^[GERC] ' "$W/f.out" | head -n "$k") > /dev/null; then
      ok "no preimages seed $s: stops at a storage check (exit 97) after $k alike lines"
    else bad "no preimages seed $s: differs before the stop"; fi
  elif [ "$rf/$rn" = 0/0 ]; then cmp_runs "no preimages seed $s" "$W/f.out" "$W/n.out"
  else bad "no preimages seed $s: exit full=$rf disk3=$rn"; fi
done
# r3 (TL_D3_R3=1, node/state_disk3_r3.tl): roots through W2's streaming
# root engine (store/r3.tl) over the store's provider (store/v3_r3p.tl),
# inline and with 1 and 4 forked workers, the store under given roots
# (store/v2_wal.tl: v2 roots nothing on the block path): every G, E, R and C
# line alike per seed; at least 40 of the 48 pipelined blocks kept at their
# seal with r3's root and storage roots and finalized from the kept layer
# (K, kept); every block finalized from staging closed again in r3 and its
# root checked against the one it was sealed with (finchecked, exit 73
# otherwise); writes streamed live, moves synced and wipes undone (rebuilt)
# seen. Then restarts every 3 finalizations (TL_D3_R3_EPOCH=3: over the
# pages, the finalized layers streamed), eviction under a 1 MiB budget, and
# kills early and late with a reopen (the WAL replayed with v2's roots) that
# passes a second workload; a given root off by a bit (TL_D3_R3_CANARY) must
# be caught.
RB=0
for s in $(seq 1 "$SEEDS"); do
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  for R in 0 1 4; do
    cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
    rr=0
    TL_D3_R3=1 TL_D3_R3_W=$R "$W/s3" "$STEPS" "$s" 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" || rr=$?
    if [ "$rr" = 0 ]; then cmp_runs "r3 R=$R seed $s" "$W/f.out" "$W/r.out"; else bad "r3 R=$R seed $s: exit $rr: $(grep -m1 'state_disk3' "$W/r.out")"; fi
    fc=$(r3s "$W/r.out" finchecked); lv=$(r3s "$W/r.out" live); sy=$(r3s "$W/r.out" syncs)
    RB=$((RB + $(r3s "$W/r.out" rebuilt || echo 0)))
    if [ -n "$fc" ] && [ "$fc" -ge 1 ] && [ "$lv" -ge 1 ] && [ "$sy" -ge 1 ]; then ok "r3 R=$R seed $s: $fc finalizations from staging checked against their sealed roots, $lv live writes, $sy moves"
    else bad "r3 R=$R seed $s: counters finchecked=$fc live=$lv syncs=$sy"; fi
    k=$(kfin "$W/r.out")
    [ -n "$k" ] && [ "$k" -ge 40 ] && ok "r3 R=$R seed $s: $k of 48 pipelined blocks finalized from layers kept with r3's roots" || bad "r3 R=$R seed $s: kept-root finalizations $k"
  done
done
[ "$RB" -ge 1 ] && ok "r3: $RB accounts rebuilt after an undone wipe" || bad "r3: no undone wipe was rebuilt"
# r3's warm-up in the background (TL_D3_WARM_BG=1: the open posts it and does
# not wait, node/state_disk3_r3.tl d3s_warm): alike, and the open said so
"$W/sf" "$STEPS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
for R in 1 4; do
  cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
  rr=0
  TL_D3_R3=1 TL_D3_R3_W=$R TL_D3_WARM_BG=1 "$W/s3" "$STEPS" 1 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" 2>&1 || rr=$?
  if [ "$rr" = 0 ] && grep -q '^state_disk3: r3 warm-up in the background' "$W/r.out" && ! grep -q '^state_disk3: r3 warm-up done ms' "$W/r.out"; then
    cmp_runs "r3 R=$R warm-up in the background ($(grep -c 'warm-up done (background)' "$W/r.out") done lines)" "$W/f.out" "$W/r.out"
  else bad "r3 R=$R warm-up in the background: exit $rr $(grep -m2 'warm-up' "$W/r.out" | tr '\n' ' ')"; fi
done
cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
"$W/sf" "$STEPS" 2 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
rr=0
env -u TL_D3_R3 "$W/s3" "$STEPS" 2 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" || rr=$?
if [ "$rr" = 0 ] && [ -n "$(r3s "$W/r.out" finchecked)" ]; then cmp_runs "r3 roots by default (no TL_D3_R3)" "$W/f.out" "$W/r.out"; else bad "default: exit $rr, or r3 did not run without TL_D3_R3"; fi
"$W/sf" "$STEPS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
rr=0
TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_R3_EPOCH=3 "$W/s3" "$STEPS" 1 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" || rr=$?
rs=$(r3s "$W/r.out" restarts)
if [ "$rr" = 0 ] && [ -n "$rs" ] && [ "$rs" -ge 1 ]; then cmp_runs "r3 restarts ($rs)" "$W/f.out" "$W/r.out"; else bad "r3 restarts: exit $rr, restarts $rs"; fi
# merges every block (TL_D3_MERGE_K=1: each merge checks its block's given
# root) and every 32, with restarts every 3 finalizations (the layers above
# the pages streamed into r3 at each), every merge rebuilding its buckets and
# checking r3's bucket records against them (TL_V2_RECHECK=1, exit 119 on a
# difference); then the canaries: a restart that streams no layer
# (TL_D3_R3_PCAN=4) and a record's leaf count off by one (TL_D3_R3_PCAN=5)
# must be caught
BK=0
for K in 1 32; do
  for R in 1 4; do
    cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
    rr=0
    TL_D3_R3=1 TL_D3_R3_W=$R TL_D3_R3_EPOCH=3 TL_D3_MERGE_K=$K TL_V2_RECHECK=1 "$W/s3" "$STEPS" 1 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" || rr=$?
    BK=$((BK + $(r3s "$W/r.out" bkrec || echo 0)))
    rs=$(r3s "$W/r.out" restarts)
    if [ "$rr" = 0 ] && [ -n "$rs" ] && [ "$rs" -ge 1 ]; then cmp_runs "r3 merges every $K, R=$R, $rs restarts" "$W/f.out" "$W/r.out"; else bad "r3 merges every $K, R=$R: exit $rr, restarts $rs"; fi
  done
done
cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
rr=0
TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_R3_EPOCH=3 TL_D3_R3_PCAN=4 "$W/s3" "$STEPS" 1 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" 2>&1 || rr=$?
if [ "$rr" != 0 ] || ! diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/r.out") > /dev/null; then ok "r3 canary (a restart without the layers streamed) caught: exit $rr"
else bad "r3 canary (a restart without the layers streamed) not caught"; fi
[ "$BK" -ge 1 ] && ok "r3: $BK bucket records handed to v2's merges" || bad "r3: no bucket record handed"
caught=0
for s in 2 3 4; do
  [ "$caught" = 0 ] || break
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f5.out" || :
  cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
  rr=0
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_MERGE_K=1 TL_V2_RECHECK=1 TL_D3_R3_PCAN=5 "$W/s3" "$STEPS" "$s" 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" 2>&1 || rr=$?
  [ "$rr" != 0 ] && caught=$s
done
[ "$caught" != 0 ] && ok "r3 canary (a bucket record's count off by one) caught at seed $caught" || bad "r3 canary (a wrong bucket record) never caught"
cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
rr=0
TL_D3_R3=1 TL_D3_R3_W=4 TL_V3_RT_MIB=1 "$W/s3" "$STEPS" 1 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" || rr=$?
ne=$(grep -c '^state_disk3: evicted ' "$W/r.out" || :)
if [ "$rr" = 0 ] && [ "$ne" -ge 1 ]; then cmp_runs "r3 evict ($ne evictions)" "$W/f.out" "$W/r.out"; else bad "r3 evict: exit $rr, $ne evictions"; fi
# the 10th finalization from staging handed a root off by a bit
# (TL_D3_R3_CANARY=10): the store's root after that commit is not the head's
# (the driver's check), and a merge's root check (exit 116) or the next
# block's parent check would fail too
cp --sparse=always "$W/a.v2" "$W/r.v2"; rm -f "$W/r.v2.wal"
rr=0
TL_D3_R3=1 TL_D3_R3_W=1 TL_D3_R3_CANARY=10 "$W/s3" "$STEPS" 1 0 16 "$W/r.v2" 1 < "$W/g.lines" > "$W/r.out" 2>&1 || rr=$?
if [ "$rr" != 0 ] || ! diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/r.out") > /dev/null; then ok "r3 canary (a finalization's given root off by a bit) caught: exit $rr"
else bad "r3 canary (a wrong given root) not caught"; fi
for ms in 150 700; do
  cp --sparse=always "$W/a.v2" "$W/k.v2"; rm -f "$W/k.v2.wal"
  TL_D3_R3=1 TL_D3_R3_W=4 "$W/s3" "$STEPS" 1 0 16 "$W/k.v2" 1 < "$W/g.lines" > /dev/null 2>&1 & kp=$!
  sleep "0.$(printf '%03d' "$ms")"; kill -9 "$kp" 2>/dev/null || :; wait "$kp" 2>/dev/null || :
  rk=0
  TL_D3_R3=1 TL_D3_R3_W=4 "$W/s3" "$STEPS" 99 0 16 "$W/k.v2" 1 < "$W/g.lines" > "$W/k.out" 2>&1 || rk=$?
  g=$(sed -n 's/^G //p' "$W/k.out")
  if [ "$rk" = 0 ] && [ -n "$g" ] && { [ "$g" = "$ROOT" ] || grep -q "^C [0-9]* $g\$" "$W/f.out" || grep -q "^R [Zz] [0-9]* $g " "$W/f.out"; }; then
    ok "r3: killed at $ms ms, reopened at a commit and passes"
  else bad "r3: killed at $ms ms, reopen exit $rk root $g: $(head -c 200 "$W/k.out" | tr '\n' ' ')"; fi
done
# the expiring-nonce ring and seen set (node/state_disk3_hot.tl): a store
# whose Nonce precompile holds a ring that came round (nonce_dump.py: 400
# hashes, their seen slots, the pointer at 0), the workload's
# check_and_mark in a quarter of the blocks (the driver's nonce argument),
# a 1 MiB budget so committed ring and seen entries leave the table and
# their misses come back from the tables (synced before every eviction):
# alike, every answer equal to the store's (TL_D3H_CHECK=1, exit 75 on a
# difference), and ring, seen and new-hash answers given (each mark's
# fresh hash's seen slot noted, as selection and the handler note theirs:
# node/handler.tl hd_seen_note, d3h_noted answers it absent). Canary: with
# TL_D3H_CHECK=2 every slot the tables do not name counts as noted (ring
# slots, the pointer answered zero), which the check must catch (exit 75).
fi
NS=$((STEPS * 10))
if part b || part c; then
cp "$W/d1.bin" "$W/d2.bin"
python3 -I tests/node/state_disk3/nonce_dump.py "$W/d2.bin" 400 3
TL_V2_BUCKET=16 "$W/dt2" import "$W/h.v2" "$W/d2.bin" < "$W/g.lines" > /dev/null
fi
if part b; then
# the feeder (d3hf_*: ring and seen entries made resident between blocks,
# their hashes from the builder's process) off in seed 1, so the misses
# are answered, and on (the default) in seed 3 and with a 32 MiB budget in
# seed 5, where it must insert ring and seen entries; every inserted
# hash recomputed and value read from the store too (TL_D3H_CHECK=1)
for s in 1 3 5; do
  cp --sparse=always "$W/h.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
  rf=0; rh=0
  "$W/sf" "$NS" "$s" 0 16 "$W/d2.bin" 1 1 400 < "$W/g.lines" > "$W/f.out" || rf=$?
  # seed 3 with r3's roots (TL_D3_R3=1, 2 workers)
  r3=0; [ "$s" = 3 ] && r3=1
  fd=1; [ "$s" = 1 ] && fd=0
  mib=1; [ "$s" = 5 ] && mib=32
  # seed 5 evicts nothing, so nothing waits for the builder: its tables are
  # adopted at open (TL_D3H_WAIT=1), as a node past the build's seconds
  TL_D3H_WAIT=1 TL_D3H_FEED=$fd TL_D3_R3=$r3 TL_D3_R3_W=2 TL_V3_RT_MIB=$mib TL_D3H_CHECK=1 "$W/s3" "$NS" "$s" 0 16 "$W/i.v2" 1 1 400 < "$W/g.lines" > "$W/h.out" || rh=$?
  nl=$(grep '^state_disk3: nonce ring ' "$W/h.out" | tail -n 1)
  ar=$(echo "$nl" | sed -n 's/.* answers ring\/seen\/absent \([0-9]*\) \([0-9]*\) .*/\1/p')
  as=$(echo "$nl" | sed -n 's/.* answers ring\/seen\/absent \([0-9]*\) \([0-9]*\) .*/\2/p')
  fr=$(echo "$nl" | sed -n 's/.* fed ring\/seen\/refused\/bufs \([0-9]*\) \([0-9]*\) .*/\1/p')
  fs=$(echo "$nl" | sed -n 's/.* fed ring\/seen\/refused\/bufs \([0-9]*\) \([0-9]*\) .*/\2/p')
  an=$(echo "$nl" | sed -n 's/.* new \([0-9]*\).*/\1/p')
  if [ "$fd" = 0 ]; then want="${ar:-0} -ge 1 -a ${as:-0} -ge 1 -a ${fr:-1} -eq 0"; else want="${fr:-0} -ge 1 -a ${fs:-0} -ge 1"; fi
  want="$want -a ${an:-0} -ge 1"
  # shellcheck disable=SC2086
  if [ "$rf/$rh" = 0/0 ] && [ $want ]; then cmp_runs "nonce seed $s (feeder $fd, budget $mib MiB: ring $ar, seen $as answers, $fr, $fs fed, new-hash $an answers)" "$W/f.out" "$W/h.out"
  else bad "nonce seed $s: exit full=$rf disk3=$rh: $nl"; fi
done
# the feeder's canary (TL_D3H_FEED=9: every 7th ring index's hashed key off
# by a bit): the check mode stops at it (75)
cp --sparse=always "$W/h.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
rh=0
TL_D3H_WAIT=1 TL_D3H_FEED=9 TL_V3_RT_MIB=32 TL_D3H_CHECK=1 "$W/s3" "$NS" 5 0 16 "$W/i.v2" 1 1 400 < "$W/g.lines" > "$W/h.out" 2>&1 || rh=$?
if [ "$rh" = 75 ]; then ok "nonce feeder canary (a hashed key off by a bit) caught: exit 75"; else bad "nonce feeder canary not caught: exit $rh"; fi
cp --sparse=always "$W/h.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
rh=0
TL_V3_RT_MIB=1 TL_D3H_CHECK=2 "$W/s3" "$NS" 1 0 16 "$W/i.v2" 1 1 400 < "$W/g.lines" > "$W/h.out" 2>&1 || rh=$?
if [ "$rh" = 75 ] && grep -q '^state_disk3: nonce answer differs' "$W/h.out"; then ok "nonce canary (every unnamed slot taken as noted) caught: $(grep -m1 '^state_disk3: nonce answer differs' "$W/h.out")"
else bad "nonce canary not caught: exit $rh"; fi
# the hashed-key hint (store/mpt.tl st_hk_hint: each fresh hash's seen slot
# with its keccak, as selection leaves a worker's; d3h_answer1 takes it,
# TL_D3H_CHECK=1 recomputing every one): its canary (TL_D3H_HKCAN=1, each
# taken key off by a bit) must be caught (exit 75)
cp --sparse=always "$W/h.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
rh=0
TL_V3_RT_MIB=1 TL_D3H_FEED=0 TL_D3H_CHECK=1 TL_D3H_HKCAN=1 "$W/s3" "$NS" 1 0 16 "$W/i.v2" 1 1 400 < "$W/g.lines" > "$W/h.out" 2>&1 || rh=$?
if [ "$rh" = 75 ] && grep -q '^state_disk3: hinted key differs' "$W/h.out"; then ok "hint canary (a taken hashed key off by a bit) caught: exit 75"
else bad "hint canary not caught: exit $rh"; fi
# and with destroys of the precompile among the workload's (no chain makes
# one): a committed one drops the tables (off 12), alike before and after
destroy_runs 2 4
# the split mempool process's seen answers (node/state_disk3_rds.tl): a
# forked reader (TL_SPLITVAL=1 with TL_D3RS_T=1: src-tl/tests/d3rs_front.tl,
# st_fork_rd 3 as the mempool process) reads ring slots, the seen slots of
# the hashes they hold and fresh hashes' seen slots, each noted, at views
# it opens while this process runs the nonce workload (commits, a sync
# before every eviction, evictions under the 1 MiB budget, the builder's
# tables adopted meanwhile in seed 1 and before the first block in seed 5):
# alike, and with TL_D3H_CHECK=1 (seed 1; TL_D3R_SEEN=2 as well in seed 5)
# every answer the seen set gave compared with the store at the same view
# (exit 75 on a difference, which this test reads from the output: the
# reader is a child), answers given; the first view (pinned at the first
# block) held until a hash marked after it has left the record table,
# whose seen slot must then read 0 at that view (the oracle, reached in
# every run: the view re-pinned, as the epoch bound makes it), and every
# later 8th view at most about 2 s for the same. Canaries: the
# generation and held words ignored (TL_D3H_CHECK=2, the owner's canary
# knob, or TL_D3R_SEEN=3: answers from the builder's half-built tables,
# before the owner holds them and its own canary can fire) caught by the
# reader's store check; the epoch bound
# ignored (TL_D3R_SEEN=4: a value synced after the view) caught by the
# oracle, in seed 1 and in seed 3.
rds_wait() { local t=0; while pgrep -f "$W/i.v2" > /dev/null && [ $t -lt 100 ]; do sleep 0.1; t=$((t + 1)); done; }
rds_run() { # seed TL_D3R_SEEN extra-env
  cp --sparse=always "$W/h.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
  rh=0
  # shellcheck disable=SC2086
  env TL_SPLITVAL=1 TL_D3RS_T=1 TL_D3R_SEEN=$2 TL_V3_RT_MIB=1 TL_D3H_CHECK=1 $3 "$W/s3" "$NS" "$1" 0 16 "$W/i.v2" 1 1 400 < "$W/g.lines" > "$W/h.out" 2>&1 || rh=$?
  rds_wait
}
for s in 1 5; do
  rf=0
  "$W/sf" "$NS" "$s" 0 16 "$W/d2.bin" 1 1 400 < "$W/g.lines" > "$W/f.out" || rf=$?
  m=1; ex=""; [ "$s" = 5 ] && { m=2; ex=TL_D3H_WAIT=1; }
  rds_run "$s" "$m" "$ex"
  l=$(grep '^state_disk3: rd seen answered ' "$W/h.out" | tail -n 1)
  # "... answered A named N fell back gen/epoch/unheld G E U checked/unchecked C K"
  v=$(echo "$l" | sed -n 's/.* answered \([0-9]*\) named \([0-9]*\) fell back gen\/epoch\/unheld \([0-9]*\) \([0-9]*\) \([0-9]*\) checked\/unchecked \([0-9]*\) \([0-9]*\)/\1 \2 \3 \4 \5 \6 \7/p')
  set -- ${v:-x x x x x x x}
  o=$(grep '^state_disk3: rd seen oracle checked' "$W/h.out" | tail -n 1)
  # the oracle reached: "... checked <c> repinned <r> older <naps>", c + r > 0
  orc=$(echo "$o" | sed -n 's/.* checked \([0-9]*\) repinned \([0-9]*\) .*/\1 + \2/p')
  orc=$((${orc:-0}))
  if [ "$rf/$rh" != 0/0 ] || [ "$1" = x ] || grep -q 'differs' "$W/h.out" || [ "$6" -lt 1 ] || [ -z "$o" ] || [ "$orc" -lt 1 ]; then
    bad "split seen answers seed $s: exit full=$rf disk3=$rh: [$l] [$o] $(grep -m1 differs "$W/h.out" || :)"
  else cmp_runs "split seen answers seed $s ($1 answered, $2 named, $6 equal to the store, $7 not compared; fell back: $3 generation, $4 re-pinned, $5 not held; ${o#state_disk3: rd seen })" "$W/f.out" "$W/h.out"; fi
done
rds_run 1 1 TL_D3H_CHECK=2
if grep -q '^state_disk3: rd seen answer differs' "$W/h.out"; then ok "split seen canary (TL_D3H_CHECK=2: generation and held ignored) caught: $(grep -m1 '^state_disk3: rd seen answer differs' "$W/h.out")"
else bad "split seen canary (TL_D3H_CHECK=2: generation and held ignored) not caught: exit $rh $(grep -m1 'nonce answer differs' "$W/h.out" || :)"; fi
caught=""; missed=""
for s in 1 3; do
  rds_run "$s" 4 ""
  if grep -q '^state_disk3: rd seen oracle differs' "$W/h.out"; then caught="$caught $s: $(grep -m1 '^state_disk3: rd seen oracle differs' "$W/h.out")"; else missed="$missed $s"; fi
done
[ -z "$missed" ] && ok "split seen canary (epoch bound ignored) caught in seed$caught" || bad "split seen canary (epoch bound ignored) not caught in seed$missed"
# the stager (TL_D3_STX=1 with r3's forked workers, node/state_disk3_stx.tl):
# a forked process owns the store and stages and finalizes every committed
# block the validator hands it; the validator reads the store at a view that
# lags the table (the table evicts nothing newer). At 1 and 4 workers every
# G, E, R and C line alike, the store's root after every commit the head's
# (the driver's check, once the stager took every block), most blocks handed
# from their keep and at least 40 of the 48 pipelined ones; inline r3 runs
# no stager. Merges every block and every 32 with every merge checking r3's
# records, a 1 MiB budget, the split mempool process reading through it
# (it waits for the stager's epoch; with TL_D3R_LAG=1 it reads misses from
# a view behind the table instead, the 1 MiB budget evicting under it), the
# pipelined phase, the nonce
# workload with destroys, kills and reopens: alike or at a commit. Canaries:
# a given root off by a bit (TL_D3_R3_CANARY=10), a record's leaf count
# off by one (TL_D3_R3_PCAN=5, exit 119 from the stager's merge), the
# attach's keep staged with the open block shown (TL_D3P_CANARY=1) and the
# ring's pages given back past the entries taken (TL_D3X_PCAN=1) caught.
# Merging every block, some views move on at a block's begin (padv), ahead
# of its reads.
# The ring resident at its smallest (TL_D3X_RING=64 MiB, the default 512:
# node/state_disk3_stx.tl), wrapping many times: alike. Off (TL_D3X_RING=0),
# the ring's taken pages given back (TL_D3X_PUNCH=1: at every pass between
# blocks) with 4 workers, merges every block, the split mempool process and
# a 1 MiB budget: alike, some pages given back.
for s in $(seq 1 "$SEEDS"); do
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  for R in 1 4; do
    cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
    rx=0
    TL_D3_R3=1 TL_D3_R3_W=$R TL_D3_STX=1 "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
    k=$(kfin "$W/x.out"); kp=$(stx "$W/x.out" kpub); tk=$(stx "$W/x.out" taken)
    if [ "$rx" = 0 ] && [ -n "$tk" ] && [ "$tk" -ge 1 ] && [ -n "$k" ] && [ "$k" -ge 40 ] && [ "${kp:-0}" -ge 20 ]; then
      cmp_runs "stager R=$R seed $s ($tk blocks taken, $kp from a keep, $k of 48 pipelined)" "$W/f.out" "$W/x.out"
    else bad "stager R=$R seed $s: exit $rx K $k $(grep '^stx ' "$W/x.out" | tail -1) $(grep -m1 'state_disk3' "$W/x.out")"; fi
  done
done
"$W/sf" "$STEPS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
rx=0
TL_D3_R3=1 TL_D3_R3_W=0 TL_D3_STX=1 "$W/s3" "$STEPS" 1 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
if [ "$rx" = 0 ] && ! grep -q '^stx ' "$W/x.out"; then cmp_runs "stager: inline r3 runs none" "$W/f.out" "$W/x.out"; else bad "stager inline: exit $rx $(grep '^stx ' "$W/x.out")"; fi
for e in "TL_D3_MERGE_K=1 TL_V2_RECHECK=1" "TL_D3_MERGE_K=32 TL_V2_RECHECK=1 TL_D3_R3_W=4" "TL_V3_RT_MIB=1" "TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_V3_PF_BLK=1" "TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_V3_PF_BLK=0 TL_V3_RT_MIB=1" "TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_V3_PF_BLK=1 TL_D3R_LAG=1" "TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_V3_PF_BLK=0 TL_V3_RT_MIB=1 TL_D3R_LAG=1" "TL_D3X_RING=0 TL_D3X_PUNCH=1 TL_D3_R3_W=4" "TL_D3X_RING=0 TL_D3X_PUNCH=1 TL_D3_MERGE_K=1 TL_V2_RECHECK=1 TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_D3R_LAG=1 TL_V3_RT_MIB=1" "TL_D3X_RING=64 TL_D3_R3_W=4" "TL_D3X_RING=64 TL_D3_MERGE_K=1 TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_D3R_LAG=1"; do
  for s in 1 2; do
    "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
    cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
    rx=0
    # shellcheck disable=SC2086
    env TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 $e "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
    case "$e" in *PUNCH*) [ "$(stx "$W/x.out" punched)" -gt 0 ] 2> /dev/null || rx="$rx (no ring page given back)";; esac
    # merges every block: the view follows adoptions at a block's begin
    # (state_disk3_stx.tl d3x_pre), not only at a read
    case "$e" in TL_D3_MERGE_K=1*) [ "$(stx "$W/x.out" padv)" -gt 0 ] 2> /dev/null || rx="$rx (no view moved ahead of a block)";; esac
    if [ "$rx" = 0 ] && [ -n "$(stx "$W/x.out" taken)" ]; then cmp_runs "stager $e seed $s ($(stx "$W/x.out" taken) taken, $(stx "$W/x.out" advances) views, $(stx "$W/x.out" padv) ahead of a block, $(stx "$W/x.out" radv) at a read)" "$W/f.out" "$W/x.out"
    else bad "stager $e seed $s: exit $rx $(grep -m1 'state_disk3' "$W/x.out")"; fi
  done
done
# the merge's pages read ahead (TL_D3X_WARM, node/state_disk3_stx.tl d3xw_*)
# with merges every block: in index order, paced by the merge's own reads (1,
# the default), every page at once in layer order (2), none (0). Alike, every
# run with a warmer has one that read pages, and none prints with 0.
for wm in 1 2 0; do
  "$W/sf" "$STEPS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_D3_MERGE_K=1 TL_D3X_WARM=$wm "$W/s3" "$STEPS" 1 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  nw=$(grep -c '^state_disk3: merge read-ahead pages [1-9]' "$W/x.out" || :)
  na=$(grep -c '^state_disk3: merge read-ahead pages' "$W/x.out" || :)
  if [ "$wm" = 0 ]; then [ "${na:-0}" = 0 ] || rx="$rx ($na warmers with TL_D3X_WARM=0)"
  else [ "${nw:-0}" -ge 1 ] || rx="$rx (no warmer read a page)"; fi
  if [ "$rx" = 0 ]; then cmp_runs "stager TL_D3X_WARM=$wm ($na warmers, $nw read pages)" "$W/f.out" "$W/x.out"
  else bad "stager TL_D3X_WARM=$wm: exit $rx $(grep -m1 'state_disk3' "$W/x.out")"; fi
done
fi
if part c; then
sx_runs
xrest_runs
evict_runs
# workers that live long after a restart (a budget of 1,500 units: a restart
# every ~40 closes) over 4x the steps at 4 workers: alike, at least two
# restarts. Canary TL_D3S_XCAN=3 (r3's own region read-only in the workers
# the stager forks): they die, and the error line names their signal.
LS=$((STEPS * 4))
"$W/sf" "$LS" 1 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
rx=0
TL_D3_R3=1 TL_D3_R3_W=4 TL_D3_STX=1 TL_D3_R3_XU=1500 TL_D3X_SLOW=1 "$W/s3" "$LS" 1 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
xr=$(stx "$W/x.out" xrest || :)
if [ "$rx" = 0 ] && [ "${xr:-0}" -ge 2 ]; then cmp_runs "stager restart, long-lived workers ($LS steps, $xr restarts)" "$W/f.out" "$W/x.out"
else bad "stager restart, long-lived workers: exit $rx restarts ${xr:-none} $(grep -m1 'r3 failed' "$W/x.out" || :)"; fi
cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
rx=0
TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_D3_R3_XU=64 TL_D3S_XCAN=3 "$W/s3" "$STEPS" 1 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
if [ "$rx" = 74 ] && grep -q 'r3 failed, error 8 .* dead [1-9][0-9]* pid [0-9]* signal 11' "$W/x.out"; then ok "stager restart canary 3: the dead workers' signal named"
else bad "stager restart canary 3: exit $rx $(grep -m1 'r3 failed' "$W/x.out" || :)"; fi
# the block-begin prefetch alone with the stager (TL_V3_PF=4: admission's
# prefetch off, no side table; node/state_disk3_pfb.tl d3pf_run): the
# validator reads v2 at its view, so each batch begins as its misses do and
# a batch that met a page freed under the view runs again whole. Alike
# with full mode as is, with merges every block, the 1 MiB budget and the
# split mempool process (no side table, no admission batches), filling
# entries; with every batch's first try meeting a freed page (TL_V3_PF=10)
# every batch runs again, alike; with every try (11) every batch is
# dropped and nothing filled, alike.
pfn() { pfline "$1" | sed -n "s/.* $2 \([0-9]*\)\/\([0-9]*\).*/\1 \2/p"; }
for e in "TL_V3_PF=4" "TL_V3_PF=4 TL_D3_MERGE_K=1 TL_V2_RECHECK=1" "TL_V3_PF=4 TL_V3_RT_MIB=1" "TL_V3_PF=4 TL_SPLITVAL=1 TL_V3_PF_SPLIT=1" "TL_V3_PF=10 TL_D3_MERGE_K=1" "TL_V3_PF=11"; do
  for s in 1 2; do
    "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
    cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
    rx=0
    # shellcheck disable=SC2086
    env TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 $e "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
    t="stager $e seed $s"
    pff=$(pfn "$W/x.out" "filled a\/s" || :); pfa=$(pfn "$W/x.out" "again\/drop" || :)
    # shellcheck disable=SC2086
    set -- ${pff:-x x} ${pfa:-x x}
    case "$e" in
      *=11*) want=$([ "$1/$2" = 0/0 ] && [ "$4" != x ] && [ "$4" -ge 1 ] && echo y || :) ;;
      *=10*) want=$([ "$1" != x ] && [ "$3" != x ] && [ $(($1 + $2)) -gt 0 ] && [ "$3" -ge 1 ] && [ "$4" = 0 ] && echo y || :) ;;
      *) want=$([ "$1" != x ] && [ "$4" = 0 ] && [ $(($1 + $2)) -gt 0 ] && echo y || :) ;;
    esac
    if [ "$rx" = 0 ] && [ -n "$(stx "$W/x.out" taken)" ] && [ -n "$want" ] && ! grep -q ' side a/s \|^state_disk3: adm pf txs ' "$W/x.out"; then
      cmp_runs "$t (filled a/s $1/$2, again/drop $3/$4)" "$W/f.out" "$W/x.out"
    else bad "$t: exit $rx [$(pfline "$W/x.out")] $(grep -m1 'state_disk3: [^p]' "$W/x.out")"; fi
  done
done
# admission's reads ahead into the mempool process's epoch cache
# (node/state_disk3_rd.tl d3r_batch_fill; TL_V3_PF_ADM, node/state_disk3_pfb.tl):
# with the side table (ADM=1) and without it (2: the child's batches feed
# its own cache alone), every answer the cache gives read from the store too
# at the same epoch (TL_D3R_CCHK=1, exit 75 on a difference), with the
# lagging view and a 1 MiB budget: alike, and the child's batches put keys
# into its cache (ahead > 0); without the side table the validator takes
# nothing from one (no "side a/s" on its line). The canary
# (TL_D3R_CCHK=2: every slot put with its low bit flipped) is caught (75).
for e in "TL_V3_PF_ADM=1 TL_V3_PF_BLK=1" "TL_V3_PF_ADM=2 TL_V3_PF_BLK=1 TL_V3_RT_MIB=1" "TL_V3_PF_ADM=2 TL_V3_PF_BLK=0"; do
  for s in 1 2; do
    "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
    cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
    rx=0
    # shellcheck disable=SC2086
    env TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_D3R_LAG=1 TL_D3R_CCHK=1 $e "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
    sleep 0.2
    ah=$(grep '^d3r reads=' "$W/x.out" | tail -1 | sed -n 's/.* ahead=\([0-9]*\).*/\1/p')
    l=$(pfline "$W/x.out")
    fl=$(echo "$l" | sed -n 's/.* filled a\/s \([0-9]*\)\/\([0-9]*\) .*/\1 \2/p')
    t="ahead $e seed $s"
    case $e in
    *ADM=2*) okc=$([ "${ah:-0}" -gt 0 ] && ! echo "$l" | grep -q ' side a/s ' && echo 1 || echo 0) ;;
    *) okc=$([ "${ah:-0}" -gt 0 ] && echo "$l" | grep -q ' side a/s ' && echo 1 || echo 0) ;;
    esac
    if [ "$rx" != 0 ]; then bad "$t: exit $rx $(grep -m1 'state_disk3' "$W/x.out")"
    elif [ "$okc" != 1 ]; then bad "$t: ahead ${ah:-none}, filled [$fl], line [$l]"
    else cmp_runs "$t (ahead $ah, block-begin filled a/s ${fl:-none})" "$W/f.out" "$W/x.out"; fi
  done
done
caught=0
for s in 1 2 3; do
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 TL_V3_PF=2 TL_V3_PF_ADM=2 TL_D3R_LAG=1 TL_D3R_CCHK=2 "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  sleep 0.2
  [ "$rx" = 75 ] && grep -q '^state_disk3: rd cache answer differs' "$W/x.out" && caught=$((caught + 1))
done
[ "$caught" -ge 1 ] && ok "ahead canary (cached slots off by a bit) caught in $caught of 3 seeds" || bad "ahead canary not caught"
caught=0
for s in 1 2 3; do
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_D3_R3_CANARY=10 "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  if [ "$rx" != 0 ] || ! diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/x.out") > /dev/null; then caught=$((caught + 1)); fi
done
[ "$caught" -ge 1 ] && ok "stager: a given root off by a bit caught in $caught of 3 seeds" || bad "stager: the root canary not caught"
# the ring's pages given back up to the head (TL_D3X_PCAN=1: entries not
# taken yet punched too) must be caught: the stager reads zeros (95) or
# finalizes other writes
caught=0
for s in 1 2; do
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_D3X_RING=0 TL_D3X_PUNCH=1 TL_D3X_PCAN=1 "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  if [ "$rx" != 0 ] || ! diff <(grep '^[GERC] ' "$W/f.out") <(grep '^[GERC] ' "$W/x.out") > /dev/null; then caught=$((caught + 1)); fi
done
[ "$caught" = 2 ] && ok "stager: the ring given back past the entries taken caught in 2 of 2 seeds" || bad "stager: the ring canary caught in $caught of 2 seeds"
caught=0
for s in 2 3 4; do
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_D3_MERGE_K=1 TL_V2_RECHECK=1 TL_D3_R3_PCAN=5 "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  [ "$rx" = 119 ] && caught=$((caught + 1))
done
[ "$caught" -ge 1 ] && ok "stager: a record off by one caught (exit 119) in $caught of 3 seeds" || bad "stager: the record canary not caught"
for s in 1 2; do
  # shellcheck disable=SC2086
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" $PA < "$W/g.lines" > "$W/pf.out" || :
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  # shellcheck disable=SC2086
  TL_PIPE=1 TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" $PA < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  read -r _ pdef _ patt pkept _ _ _ <<< "$(grep '^P ' "$W/x.out" | head -1)"
  if [ "$rx" = 0 ] && [ "${pdef:-0}" -ge 25 ] && [ "${patt:-0}" -ge 20 ] && [ "${pkept:-0}" -ge 20 ]; then cmp_runs "stager pipelined seed $s ($pdef deferred, $pkept kept at the attach)" "$W/pf.out" "$W/x.out"
  else bad "stager pipelined seed $s: exit $rx $(grep '^P ' "$W/x.out" | head -1)"; fi
done
caught=0
for s in 1 2 3; do
  # shellcheck disable=SC2086
  "$W/sf" "$STEPS" "$s" 0 16 "$W/d1.bin" $PA < "$W/g.lines" > "$W/pf.out" || :
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0; ro=0
  # shellcheck disable=SC2086
  TL_PIPE=1 TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_D3P_CANARY=1 "$W/s3" "$STEPS" "$s" 0 16 "$W/x.v2" $PA < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  "$W/s3" "$STEPS" 99 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/xo.out" 2>&1 || ro=$?
  if [ "$rx/$ro" != 0/0 ] || ! diff <(grep '^[GERC] ' "$W/pf.out") <(grep '^[GERC] ' "$W/x.out") > /dev/null; then caught=$((caught + 1)); fi
done
[ "$caught" -ge 1 ] && ok "stager: the attach's keep with the open block shown caught in $caught of 3 seeds" || bad "stager: the attach canary not caught"
"$W/sf" "$STEPS" 2 0 16 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || :
for ms in 150 450 900; do
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 "$W/s3" "$STEPS" 2 0 16 "$W/x.v2" 1 < "$W/g.lines" > /dev/null 2>&1 & kp=$!
  sleep "0.$(printf '%03d' "$ms")"; kill -9 "$kp" 2>/dev/null || :; wait "$kp" 2>/dev/null || :
  rk=0
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 "$W/s3" "$STEPS" 99 0 16 "$W/x.v2" 1 < "$W/g.lines" > "$W/k.out" 2>&1 || rk=$?
  g=$(sed -n 's/^G //p' "$W/k.out")
  if [ "$rk" = 0 ] && [ -n "$g" ] && { [ "$g" = "$ROOT" ] || grep -q "^C [0-9]* $g\$" "$W/f.out" || grep -q "^R [Zz] [0-9]* $g " "$W/f.out"; }; then
    ok "stager: killed at $ms ms, reopened at a commit and passes"
  else bad "stager: killed at $ms ms, reopen exit $rk root $g: $(head -c 200 "$W/k.out" | tr '\n' ' ')"; fi
done
for sm in "3 1" "2 2"; do
  read -r s m <<< "$sm"
  cp --sparse=always "$W/h.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
  rf=0; rh=0
  "$W/sf" "$NS" "$s" 0 16 "$W/d2.bin" 1 "$m" 400 < "$W/g.lines" > "$W/f.out" || rf=$?
  TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 TL_V3_RT_MIB=1 TL_D3H_CHECK=1 "$W/s3" "$NS" "$s" 0 16 "$W/i.v2" 1 "$m" 400 < "$W/g.lines" > "$W/h.out" 2>&1 || rh=$?
  if [ "$rf/$rh" = 0/0 ] && [ -n "$(stx "$W/h.out" taken)" ]; then cmp_runs "stager nonce seed $s mode $m" "$W/f.out" "$W/h.out"
  else bad "stager nonce seed $s mode $m: exit full=$rf disk3=$rh: $(grep -m1 'state_disk3' "$W/h.out")"; fi
done
# counters and ring offsets driven past their wrap with small sizes
# (tests/node/state_disk3/wrap.sh: the nonce tables over a pre-T11 ring,
# r3's kept records ring, the forked reader's code area, the stager's
# write end), over this run's binaries
if SF="$W/sf" S3="$W/s3" DT2="$W/dt2" bash tests/node/state_disk3/wrap.sh > "$W/wrap.out" 2>&1; then ok "wrap: $(tail -n 1 "$W/wrap.out")"
else bad "wrap: $(grep '^FAIL' "$W/wrap.out" | head -n 3 | tr '
' ' ') $(tail -n 1 "$W/wrap.out")"; fi
fi
if [ -z "${PART:-}" ]; then
  kid_runs
  par_runs
fi
echo "state_disk3: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
