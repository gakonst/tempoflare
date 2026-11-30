#!/bin/sh
# In-block parallel execution (TL_PAR, docs/ARCHITECTURE.md "In-block
# parallel execution") against the sequential import.
# usage: tests/node/par/run.sh <tlc>   (from the repository root; tlc: a
#        stdin build0 like seed/tlc, used as TL0C when TL0C is unset)
#  1. node_follow (STATE_FILES=full) over tests/node/val_full/mix.txt.gz
#     (1201 blocks of a mixed devnet run) sequentially and with TL_PAR=2
#     and TL_PAR=3, TL_PAR_MIN=1 (every block with transactions goes
#     through the forked workers and the in-order committer): every blk
#     line (less its timings) identical, all_ok=1201, and par_rep>0
#     (records committed from the workers, not only reruns) and
#     par_skip>0 (reads of keys no tx of the block wrote went unchecked).
#     With TL_PAR=4 TL_PAR_SHARD=2 (sharded commit, the committer waiting
#     for the workers' marks) the same, with par_fast>0; TL_PAR_CANARY=4
#     (every record marked as reading only its worker's keys) must break
#     the chain.
#     The workers fork as a tree (worker 0 forks the rest): the same with
#     TL_PAR=5, and with TL_PAR=6 and 7 (affinity and round robin) where
#     TL_PAR_NOFORK fails one fork and its subtree, so the committer runs
#     their txs itself (under affinity without par_rep>0 or par_skip>0:
#     whether any record lands first races the forks). TL_PAR=8
#     TL_PAR_SHARD=2 runs more workers than most hosts have cores, so the
#     workers' barrier sleeps on its futex.
#     These run with TL_PAR_TRUST=0; with the trusted commit (the default
#     under sender affinity, node/handler.tl exec_par_trust) TL_PAR=2 and
#     3 give the same blk lines with par_trust>0, round robin the same
#     with par_trust=0, and TL_PAR_TRUST=2 (other workers' writes ignored)
#     must break the chain.
#     TL_PAR=8 TL_PAR_NOWAKE=1: no worker wakes the committer, so each of
#     its sleeps on a pending record ends by its timeout; the same.
#  2. canary TL_PAR_CANARY=1: the committer accepts every record without
#     checking its reads; it must break the chain (all_ok < 1201), so the
#     checks in 1 are what keeps the parallel import correct.
#     Under sender affinity (the default) and with TL_PAR_AFF=0 (round
#     robin, workers on the block's state only).
#  3. tests/node/run.sh with TL_PAR=2 TL_PAR_MIN=1 (expected.txt unchanged).
#  4. cross-block TL_PARX (exec/par_ahead.tl): the same blocks as a Y file
#     with 1, 2 and 3 workers and windows of 16 and 1024 blocks, the
#     committer waiting for each record (TL_PARX_WAIT=1) and not: blk lines
#     identical to the sequential Y import, all_ok=1201, the workers forked
#     once (parx_forks=1, 75 windows at 16), parx_rep=728 with one worker
#     waited for; TL_PAR_CANARY=1 with 2 workers must break the chain.
#     These run unplaced (TL_PARX_PIN=0: the worker counts asked for);
#     TL_PARX=64 placed (the default) must give the same blk lines with
#     fewer workers than CPUs (parx_workers).
#     Killed with SIGKILL while its workers run (TL_PARX=5, forked one by
#     one, the default), no worker is left within 2 s (parx pdeath).
#     The critical-path tracer (TL_CRIT=1) with the async root verifier
#     alone and split in two (D 0 1, D 0 2): blk lines as untraced, a crit
#     line per process, its path within 2% of the wall time and tl-crit.bin
#     written; TL_CRIT=2 (the verifier sleeps 2 ms a block) must put the
#     verifier on the critical path of at least 600 blocks.
#     The slots overlay for long-lived forks (TL_NOCOW, store/state.tl
#     st_x_on) takes new entries by default (parx_xn>0) and none with
#     TL_NOCOW=0, the same blk lines; TL_NOCOW=2 (overlay entries never
#     found again) must break the chain.
#     TL_PX_PERSIST=1 (par_ahead.tl pax_tree, pax_adapt): the committer
#     forks one worker and it forks the rest in a tree, windows adapt from
#     4,096 transactions: with 2, 3 and 5 workers, waiting and not, the same
#     blk lines, all_ok=1201, parx_forks=1; TL_PAR_CANARY=1 under it must
#     break the chain. Killed with SIGKILL while its workers run, no process
#     of the binary is left within 2 s; the canary TL_PX_PERSIST=2 (no death
#     signal in the tree's workers) must leave some.
#  5. building in parallel: the voter driver (node_propose builds every
#     block from its mempool, tests/node/val_full) over tests/node/devnet's
#     t15 run and the mixed devnet run with TL_PAR=2 and 3, TL_PAR_MIN=1:
#     every proposal the same block byte for byte as built sequentially
#     (propose_match=285 txblock_match=216, propose_match=900
#     txblock_match=383) with par_rep>0.
#  6. per-block write-back (exec/tempo.tl tp_bat, on in the sequential
#     import): TL_WBTX=1 (per tx) gives blk lines identical to it, and
#     TL_WBCANARY=1 (one changed slot left out of a flush) must break the
#     chain (state_ok < 1201).
#  7. the full-state validator's persistent workers (node/vpx.tl): its
#     catch-up over the mixed devnet run with TL_PAR=2 and 3,
#     TL_PAR_MIN=1 commits every block (state roots matched, caught up to
#     1200), the workers forked once and handed every block with
#     transactions; TL_VPX_CANARY=1 (the workers skip the overlay mirror)
#     must break the chain.
#  8. the follower's persistent workers (node/fpx.tl, the default; 1 to 6
#     run with TL_VPX=0, the per-block forks): with TL_PAR=2 and 3,
#     TL_PAR_MIN=1 every blk line identical to the sequential import,
#     all_ok=1201, the workers forked once and handed every block with
#     transactions (fpx_hands=515), par_rep>0; TL_VPX_CANARY=1 (the workers
#     skip the committed write sets) must break the chain.
#  9. the workers die with the validator: started with TL_PAR=2 (persistent
#     workers) and TL_PAR=3 TL_VPX=0 (worker trees forked per block, in a
#     process group of their own, caught or not), each killed with SIGKILL
#     once its workers run must leave no process of its binary within 2 s
#     (PR_SET_PDEATHSIG in every forked child, node/import.tl imp_pdeath).
# 10. the expiring ring pointer prediction (TL_PAR_XPTR, node/import.tl
#     imp_px_xptr0): tests/node/par/xnonce.txt.gz (707 blocks of a
#     localnet run, blocks 379 and 706 full of expiring-nonce txs) with
#     TL_PAR=2 TL_PAR_HOT=0 (those blocks handed to the workers): blk lines
#     identical to the sequential import, all_ok=707, par_rep=705 and
#     par_run=0 (every expiring tx's guessed ring pointer right), each
#     record taken by the trusted commit with its ring pointer read checked
#     by value (par_trust=705, node/handler.tl px_tr_xkey).
#     TL_PAR_CANARY=5 (every guess one too high) the same blk lines with
#     par_run=705 (each record sent back by that value check, then by the
#     commit's exact read of slot 3); TL_PAR_CANARY=6 (the same guesses,
#     reads unchecked) must break the chain, and so must TL_PAR_CANARY=5
#     with TL_PAR_TRUST=3 (the trusted commit's value check of the ring
#     pointer skipped: the check is what keeps those records right).
# Exits 1 on any failure.
set -eu
TLC=$1
export TL_VPX=0                  # 1 to 6: the per-block forks (8 the persistent workers)
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
# a test build (CANARIES=1, node/sources.sh): the canaries below
STATE_FILES=full CANARIES=1 TL0C="${TL0C:-$TLC}" sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$OUT/nf" > /dev/null
gzip -dc tests/node/val_full/mix.txt.gz > "$OUT/mix.txt"
fail=0
blk() { grep '^blk ' "$1" | sed 's/ us=.*//'; }
sum() { grep -o "$1=[0-9]*" "$2" | tail -n 1 | cut -d= -f2; }
TL_PAR=0 "$OUT/nf" < "$OUT/mix.txt" > "$OUT/seq" 2> /dev/null
blk "$OUT/seq" > "$OUT/seq.blk"
echo "seq: all_ok=$(sum all_ok "$OUT/seq") blk_lines=$(wc -l < "$OUT/seq.blk")"
[ "$(sum all_ok "$OUT/seq")" = 1201 ] || { echo "seq: all_ok is not 1201"; fail=1; }
TL_PAR=0 TL_WBTX=1 "$OUT/nf" < "$OUT/mix.txt" > "$OUT/wbtx" 2> /dev/null
blk "$OUT/wbtx" | cmp -s "$OUT/seq.blk" - || { echo "wbtx: blk lines differ from the per-block write-back"; fail=1; }
TL_PAR=0 TL_WBCANARY=1 "$OUT/nf" < "$OUT/mix.txt" > "$OUT/wbcan" 2> /dev/null || true
c=$(sum state_ok "$OUT/wbcan")
if [ "${c:-0}" -lt 1201 ]; then echo "write-back canary: caught (state_ok=$c)"; else echo "write-back canary: NOT caught"; fail=1; fi
for p in 2 3 r2 s3 t5 f5 g5 s8 w8; do
  l=$p; a=1; sh=1; nf=0; nof=0; nw=0
  case $p in r*) p=2; a=0;; s8) p=8; sh=2; nf=1;; s*) p=4; sh=2; nf=1;; t*) p=5;; f*) p=6; nof=3;; g*) p=7; a=0; nof=4;; w*) p=8; nw=1;; esac
  TL_PAR=$p TL_PAR_MIN=1 TL_PAR_AFF=$a TL_PAR_SHARD=$sh TL_PAR_NOFORK=$nof TL_PAR_NOWAKE=$nw TL_PAR_TRUST=0 "$OUT/nf" < "$OUT/mix.txt" > "$OUT/par$l" 2> /dev/null
  blk "$OUT/par$l" > "$OUT/par$l.blk"
  ok=$(sum all_ok "$OUT/par$l"); rep=$(sum par_rep "$OUT/par$l"); run=$(sum par_run "$OUT/par$l"); skip=$(sum par_skip "$OUT/par$l")
  echo "par$l: all_ok=$ok par_rep=$rep par_run=$run par_skip=$skip"
  cmp -s "$OUT/seq.blk" "$OUT/par$l.blk" || { echo "par$l: blk lines differ from sequential"; fail=1; }
  # f5 (sender affinity, worker 3's fork failed): the assignment counts
  # every worker and phase 1 waits on each one's recoveries, so the
  # committer runs the rest of a block itself (imp_px_dall) at its first
  # dead check once the failure is in; how many records land before that
  # is a race with the forks (0 to 3 on an idle 16-CPU box, hundreds on an
  # oversubscribed one), so f5 asks only for the same blk lines and all_ok
  if [ $l = f5 ]; then
    [ "$ok" = 1201 ] || { echo "par$l: all_ok wrong"; fail=1; }
  else
    [ "$ok" = 1201 ] && [ "${rep:-0}" -gt 0 ] && [ "${skip:-0}" -gt 0 ] || { echo "par$l: all_ok, par_rep or par_skip wrong"; fail=1; }
  fi
  fast=$(sum par_fast "$OUT/par$l")
  [ $nf = 0 ] || [ "${fast:-0}" -gt 0 ] || { echo "par$l: sharded commit took no record (par_fast=$fast)"; fail=1; }
done
# the trusted commit (the default)
for p in 2 3 r3; do
  a=1
  case $p in r*) p=3; a=0;; esac
  TL_PAR=$p TL_PAR_MIN=1 TL_PAR_AFF=$a "$OUT/nf" < "$OUT/mix.txt" > "$OUT/tr$p" 2> /dev/null
  ok=$(sum all_ok "$OUT/tr$p"); rep=$(sum par_rep "$OUT/tr$p"); tr=$(sum par_trust "$OUT/tr$p")
  echo "trust par$p aff=$a: all_ok=$ok par_rep=$rep par_trust=$tr par_run=$(sum par_run "$OUT/tr$p")"
  blk "$OUT/tr$p" | cmp -s "$OUT/seq.blk" - || { echo "trust par$p: blk lines differ from sequential"; fail=1; }
  { [ "$ok" = 1201 ] && { { [ $a = 1 ] && [ "${tr:-0}" -gt 0 ]; } || { [ $a = 0 ] && [ "${tr:-0}" = 0 ]; }; }; } || { echo "trust par$p: all_ok or par_trust wrong"; fail=1; }
done
TL_PAR=3 TL_PAR_MIN=1 TL_PAR_TRUST=2 "$OUT/nf" < "$OUT/mix.txt" > "$OUT/trcan" 2> /dev/null || true
c=$(sum all_ok "$OUT/trcan")
if [ "${c:-0}" -lt 1201 ]; then echo "trust canary: caught (all_ok=$c)"; else echo "trust canary: NOT caught"; fail=1; fi
# sharded commit's canary: every record marked as reading only its own
# worker's keys (TL_PAR_CANARY=4), the committer waiting for the marks
TL_PAR=4 TL_PAR_MIN=1 TL_PAR_SHARD=2 TL_PAR_CANARY=4 "$OUT/nf" < "$OUT/mix.txt" > "$OUT/can4" 2> /dev/null || true
c=$(sum all_ok "$OUT/can4")
if [ "${c:-0}" -lt 1201 ]; then echo "shard canary: caught (all_ok=$c)"; else echo "shard canary: NOT caught"; fail=1; fi
TL_PAR=2 TL_PAR_MIN=1 TL_PAR_CANARY=1 "$OUT/nf" < "$OUT/mix.txt" > "$OUT/can" 2> /dev/null || true
c=$(sum all_ok "$OUT/can")
if [ "${c:-0}" -lt 1201 ]; then echo "canary: caught (all_ok=$c)"; else echo "canary: NOT caught"; fail=1; fi
if TL_PAR=2 TL_PAR_MIN=1 TL0C="${TL0C:-$TLC}" sh tests/node/run.sh tests/crypto/tlc.sh > "$OUT/node" 2>&1; then echo "node vectors under TL_PAR: $(tail -n 1 "$OUT/node")"; else echo "node vectors under TL_PAR: FAIL"; tail -n 3 "$OUT/node"; fail=1; fi
awk '/^B [1-9]/ { exit } { print }' "$OUT/mix.txt" > "$OUT/gen.txt"
awk 'f && /^R / { print substr($2, 3) } /^B [1-9]/ { f = 1 }' "$OUT/mix.txt" | perl -ne 'chomp; print pack("H*", $_)' > "$OUT/mix.rlp"
{ cat "$OUT/gen.txt"; echo "Y $OUT/mix.rlp"; } > "$OUT/y.txt"
"$OUT/nf" < "$OUT/y.txt" > "$OUT/yseq" 2> /dev/null
blk "$OUT/yseq" > "$OUT/yseq.blk"
[ "$(sum all_ok "$OUT/yseq")" = 1201 ] || { echo "Y seq: all_ok is not 1201"; fail=1; }
for wt in 1 0; do
  for p in 1 2 3; do
    for win in 16 1024; do
      TL_PARX=$p TL_PARX_WIN=$win TL_PARX_WAIT=$wt TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > "$OUT/x" 2> /dev/null
      ok=$(sum all_ok "$OUT/x"); rep=$(sum parx_rep "$OUT/x"); run=$(sum parx_run "$OUT/x"); fk=$(sum parx_forks "$OUT/x")
      echo "parx$p win=$win wait=$wt: all_ok=$ok parx_rep=$rep parx_run=$run parx_forks=$fk"
      blk "$OUT/x" | cmp -s "$OUT/yseq.blk" - || { echo "parx$p win=$win wait=$wt: blk lines differ from sequential"; fail=1; }
      [ "$ok" = 1201 ] && [ "$fk" = 1 ] || { echo "parx$p win=$win wait=$wt: all_ok or parx_forks wrong"; fail=1; }
      [ $p != 1 ] || [ $wt != 1 ] || [ "$rep" = 728 ] || { echo "parx1 wait=1: parx_rep is not 728"; fail=1; }
    done
  done
done
# placed: the committer on a core of its own, at most one worker per other core
TL_PARX=64 TL_PARX_WIN=64 "$OUT/nf" < "$OUT/y.txt" > "$OUT/x" 2> /dev/null
ok=$(sum all_ok "$OUT/x"); nw=$(sum parx_workers "$OUT/x"); nc=$(nproc)
echo "parx placed: all_ok=$ok parx_workers=$nw cpus=$nc parx_rep=$(sum parx_rep "$OUT/x")"
blk "$OUT/x" | cmp -s "$OUT/yseq.blk" - || { echo "parx placed: blk lines differ from sequential"; fail=1; }
[ "$ok" = 1201 ] && [ "${nw:-0}" -ge 1 ] && { [ "$nc" -lt 2 ] || [ "$nw" -lt "$nc" ]; } || { echo "parx placed: all_ok or parx_workers wrong"; fail=1; }
# more workers than TL_PAR's 16 (PX_MAXW), waiting for each record: the
# committer's dead-worker check walks all of them (node/import.tl PX_MAXK;
# with fuel PX_MAXW it trapped at the first wait past block 78, as the
# placed run above does on a box of 18 or more cores)
TL_PARX=17 TL_PARX_WIN=64 TL_PARX_WAIT=1 TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > "$OUT/x17" 2> /dev/null || echo "parx17: exit $?"
ok=$(sum all_ok "$OUT/x17")
echo "parx17 wait=1: all_ok=$ok parx_workers=$(sum parx_workers "$OUT/x17")"
blk "$OUT/x17" | cmp -s "$OUT/yseq.blk" - && [ "$ok" = 1201 ] || { echo "parx17: FAIL"; fail=1; }
TL_PARX=2 TL_PARX_WIN=64 TL_PARX_WAIT=1 TL_PAR_CANARY=1 TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > "$OUT/xcan" 2> /dev/null || true
c=$(sum all_ok "$OUT/xcan")
if [ "${c:-0}" -lt 1201 ]; then echo "parx canary: caught (all_ok=$c)"; else echo "parx canary: NOT caught"; fail=1; fi
# Q's early error exit must reap Y workers as well as the ordinary EOF.
# Reuse this suite's actual compiled follower; no second build or swarm.
if python3 -I -B tests/node/par/stop_bad.py "$OUT/nf" "$OUT/stop-bad" > "$OUT/stop-bad.log" 2>&1; then
  echo "Q stop_bad: semantic state_root canary caught, no surviving workers"
else
  cat "$OUT/stop-bad.log"
  exit 1                         # never continue after unconfirmed cleanup
fi
# the critical-path tracer (TL_CRIT, node/import.tl cr_) with the async
# root verifier, alone (D 0 1) and split (D 0 2): the same blk lines as
# untraced, a crit line per process, the path summed to the wall time and
# tl-crit.bin written; its canary TL_CRIT=2 (the verifier sleeps 2 ms a
# block) must put the verifier on the critical path of most blocks
for d in 1 2; do
  { cat "$OUT/gen.txt"; echo "D 0 $d"; echo "Y $OUT/mix.rlp"; } > "$OUT/yd.txt"
  TL_PARX=2 TL_PARX_WIN=64 TL_PARX_PIN=0 "$OUT/nf" < "$OUT/yd.txt" > "$OUT/xd0" 2> /dev/null
  blk "$OUT/xd0" > "$OUT/xd0.blk"
  # Every run must give the untraced blk lines, its crit lines and
  # tl-crit.bin, and a path no longer than the wall time. The path within
  # 2% of the wall time is timing (under load the walk can stop short,
  # stop_ms), so it must hold in one of up to 3 runs, not always the first.
  tries=0; tm=0
  while [ $tries -lt 3 ] && [ $tm = 0 ]; do
    tries=$((tries + 1))
    rm -f "$OUT/tl-crit.bin"
    (cd "$OUT" && TL_CRIT=1 TL_PARX=2 TL_PARX_WIN=64 TL_PARX_PIN=0 ./nf < yd.txt > xd1 2> /dev/null)
    ok=$(sum all_ok "$OUT/xd1"); pm=$(sum path_ms "$OUT/xd1"); wm=$(grep '^crit path_ms=' "$OUT/xd1" | grep -o 'wall_ms=[0-9]*' | cut -d= -f2)
    np=$(grep -c '^crit proc=' "$OUT/xd1" || true); mg=$(head -c 8 "$OUT/tl-crit.bin" 2> /dev/null || true)
    echo "crit d=$d: all_ok=$ok path_ms=$pm wall_ms=$wm procs=$np run=$tries"
    blk "$OUT/xd1" | cmp -s "$OUT/xd0.blk" - || { echo "crit d=$d: blk lines differ from untraced"; fail=1; }
    [ "$ok" = 1201 ] && [ "$(sum all_ok "$OUT/xd0")" = 1201 ] && [ "${np:-0}" -ge 3 ] && [ "$mg" = TLCRIT01 ] && [ -n "$pm" ] && [ -n "$wm" ] && [ "$pm" -le $((wm + 5)) ] || { echo "crit d=$d: all_ok, crit lines or tl-crit.bin wrong"; fail=1; pm=0; wm=0; tm=1; }
    [ $((pm * 50 + 250)) -ge $((wm * 49)) ] && tm=1
  done
  [ $((pm * 50 + 250)) -ge $((wm * 49)) ] || { echo "crit d=$d: path not within 2% of the wall time in $tries runs"; fail=1; }
done
{ cat "$OUT/gen.txt"; echo "D 0 1"; echo "Y $OUT/mix.rlp"; } > "$OUT/yd.txt"
(cd "$OUT" && TL_CRIT=2 TL_PARX=2 TL_PARX_WIN=64 TL_PARX_PIN=0 ./nf < yd.txt > xdc 2> /dev/null) || true
vb=$(grep '^crit blocks' "$OUT/xdc" | tr ' ' '\n' | awk -F= '/^verifier\./ { n += $2 } END { print n + 0 }')
if [ "$vb" -ge 600 ]; then echo "crit canary: caught (verifier critical on $vb blocks)"; else echo "crit canary: NOT caught (verifier critical on $vb blocks)"; fail=1; fi
# the slots overlay under the long-lived workers (TL_NOCOW, store/state.tl
# st_x_on): on by default (new entries in it, parx_xn>0), off with
# TL_NOCOW=0, the same blk lines either way; TL_NOCOW=2 (its entries never
# found again) must break the chain
for nc in 1 0; do
  TL_NOCOW=$nc TL_PARX=2 TL_PARX_WIN=64 TL_PARX_WAIT=1 TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > "$OUT/x" 2> /dev/null
  ok=$(sum all_ok "$OUT/x"); xn=$(sum parx_xn "$OUT/x")
  echo "parx nocow=$nc: all_ok=$ok parx_xn=$xn parx_rep=$(sum parx_rep "$OUT/x")"
  blk "$OUT/x" | cmp -s "$OUT/yseq.blk" - || { echo "parx nocow=$nc: blk lines differ from sequential"; fail=1; }
  if [ $nc = 1 ]; then want="${xn:-0}"; [ "$want" -gt 0 ] || want=bad; else want=0; fi
  [ "$ok" = 1201 ] && [ "${xn:-0}" = "$want" ] || { echo "parx nocow=$nc: all_ok or parx_xn wrong"; fail=1; }
done
TL_NOCOW=2 TL_PARX=2 TL_PARX_WIN=64 TL_PARX_WAIT=1 TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > "$OUT/xcan" 2> /dev/null || true
c=$(sum all_ok "$OUT/xcan")
if [ "${c:-0}" -lt 1201 ]; then echo "nocow canary: caught (all_ok=$c)"; else echo "nocow canary: NOT caught"; fail=1; fi
# TL_PX_PERSIST: the workers forked in a tree (the committer forks one),
# windows adapted from 4,096 transactions
for wt in 1 0; do
  for p in 2 3 5; do
    TL_PX_PERSIST=1 TL_PARX=$p TL_PARX_WIN=16 TL_PARX_WAIT=$wt TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > "$OUT/x" 2> /dev/null
    ok=$(sum all_ok "$OUT/x"); fk=$(sum parx_forks "$OUT/x"); nw=$(sum parx_workers "$OUT/x")
    echo "persist parx$p wait=$wt: all_ok=$ok parx_forks=$fk parx_workers=$nw parx_rep=$(sum parx_rep "$OUT/x") parx_run=$(sum parx_run "$OUT/x")"
    blk "$OUT/x" | cmp -s "$OUT/yseq.blk" - || { echo "persist parx$p wait=$wt: blk lines differ from sequential"; fail=1; }
    [ "$ok" = 1201 ] && [ "$fk" = 1 ] && [ "$nw" = $p ] || { echo "persist parx$p wait=$wt: all_ok, parx_forks or parx_workers wrong"; fail=1; }
  done
done
TL_PX_PERSIST=1 TL_PARX=3 TL_PARX_WIN=64 TL_PARX_WAIT=1 TL_PAR_CANARY=1 TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > "$OUT/xcan" 2> /dev/null || true
c=$(sum all_ok "$OUT/xcan")
if [ "${c:-0}" -lt 1201 ]; then echo "persist canary: caught (all_ok=$c)"; else echo "persist canary: NOT caught"; fail=1; fi
# killed, the workers forked one by one (the default) die with the
# committer: before, a committer that died (a trap, SIGKILL) left them
# polling for a window that never comes, on their pinned CPUs
TL_PARX=5 TL_PARX_WIN=16 TL_PARX_WAIT=1 TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > /dev/null 2>&1 &
np=$!
i=0; while [ "$(pgrep -P $np | wc -l)" -lt 5 ] && [ $i -lt 3000 ]; do i=$((i + 1)); done
kill -STOP $np 2> /dev/null || true
wk=$(pgrep -P $np | tr '
' ' ')
kill -9 $np 2> /dev/null || true; wait $np 2> /dev/null || true
left=""; i=0
while [ $i -lt 20 ]; do
  left=""; for q in $wk; do kill -0 "$q" 2> /dev/null && left="$left $q"; done
  [ -z "$left" ] && break
  sleep 0.1; i=$((i + 1))
done
echo "parx pdeath: workers before kill=$(echo $wk | wc -w) left=${left:-none}"
[ "$(echo $wk | wc -w)" -ge 5 ] || { echo "parx pdeath: the workers never ran"; fail=1; }
[ -z "$left" ] || { echo "parx pdeath: FAIL, workers outlive the committer"; kill -9 $left 2> /dev/null; fail=1; }
# killed, the tree's workers die with the committer (TL_PX_PERSIST=2: they
# must not, each left spinning on a window that never comes); they are the
# committer's children (CLONE_PARENT), so pgrep -P finds them
for ps in 1 2; do
  TL_PX_PERSIST=$ps TL_PARX=5 TL_PARX_WIN=16 TL_PARX_WAIT=1 TL_PARX_PIN=0 "$OUT/nf" < "$OUT/y.txt" > /dev/null 2>&1 &
  np=$!
  # stopped at its first child, so the replay cannot finish (and stop its
  # workers) before the kill; the tree then forks the rest by itself
  i=0; while [ -z "$(pgrep -P $np)" ] && [ $i -lt 3000 ]; do i=$((i + 1)); done
  kill -STOP $np 2> /dev/null || true
  i=0; while [ "$(pgrep -P $np | wc -l)" -lt 5 ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i + 1)); done
  wk=$(pgrep -P $np | tr '\n' ' ')
  kill -9 $np 2> /dev/null || true; wait $np 2> /dev/null || true
  left=""; i=0
  while [ $i -lt 20 ]; do
    left=""; for q in $wk; do kill -0 "$q" 2> /dev/null && left="$left $q"; done
    [ -z "$left" ] && break
    sleep 0.1; i=$((i + 1))
  done
  echo "persist pdeath ps=$ps: workers before kill=$(echo $wk | wc -w) left=${left:-none}"
  [ "$(echo $wk | wc -w)" -ge 5 ] || { echo "persist pdeath ps=$ps: the workers never ran"; fail=1; }
  if [ $ps = 1 ] && [ -n "$left" ]; then echo "persist pdeath: FAIL, workers outlive the committer"; fail=1; fi
  if [ $ps = 2 ]; then if [ -n "$left" ]; then echo "persist pdeath canary: caught"; else echo "persist pdeath canary: NOT caught"; fail=1; fi; fi
  [ -z "$left" ] || kill -9 $left 2> /dev/null || true
done
STATE_FILES=full TL0C="${TL0C:-$TLC}" sh scripts/node-witness/build-voter.sh tests/crypto/tlc.sh "$OUT/voter" > /dev/null
gzip -dc tests/node/devnet/t15.txt.gz > "$OUT/t15.txt"
for p in 2 3 s4; do
  sh=1
  case $p in s*) p=4; sh=2;; esac
  for run in t15.txt:285:216 mix.txt:900:383; do
    f=${run%%:*}; m=${run#*:}
    tr=1; [ $sh = 1 ] || tr=0
    TL_PAR=$p TL_PAR_MIN=1 TL_PAR_SHARD=$sh TL_PAR_TRUST=$tr "$OUT/voter" < "$OUT/$f" 2> /dev/null | grep '^voter ' > "$OUT/v"
    rep=$(sum par_rep "$OUT/v")
    echo "build $f par$p: $(grep -o 'propose_match=[0-9]*\|txblock_match=[0-9]*\|par_rep=[0-9]*\|par_run=[0-9]*' "$OUT/v" | tr '\n' ' ')"
    grep -q " finfail=0 .* propose_match=${m%:*} .* txblock_match=${m#*:} " "$OUT/v" && [ "${rep:-0}" -gt 0 ] || { echo "build $f par$p: FAIL"; fail=1; }
    [ $sh = 1 ] || [ "$(sum par_fast "$OUT/v")" -gt 0 ] || { echo "build $f par$p: sharded commit took no record"; fail=1; }
  done
done
# 7: the validator's persistent workers (node/vpx.tl): its catch-up over
# the mixed devnet run commits every block through them (forked once, kept
# on its state by the overlay mirror), every state root matched; with the
# mirror skipped (TL_VPX_CANARY=1) the chain must break
CANARIES=1 sh scripts/node-devnet/build-validator.sh "${TL0C:-$TLC}" "$OUT/val" > /dev/null
gzip -dc tests/node/val_full/genesis.json.gz > "$OUT/genesis.json"
H=$(awk '$1 == "B" { h = substr($3, 3) } END { print h }' "$OUT/mix.txt")
{ echo "U 1"; cat "$OUT/mix.txt"; } > "$OUT/vmix.txt"
PORT=$((20000 + $$ % 20000))
for c in 2:0 3:0 2:1; do
  p=${c%:*}; cn=${c#*:}; PORT=$((PORT + 1))
  TL_VPX=1 TL_PAR=$p TL_PAR_MIN=1 TL_VPX_CANARY=$cn "$OUT/val" $PORT 1111111111111111111111111111111111111111111111111111111111111111 - "$OUT/genesis.json" 0 < "$OUT/vmix.txt" > "$OUT/vo" 2> /dev/null || true
  vp=$(grep -o 'vpx forks/hands/early/waits/restarts/missed [0-9/]*' "$OUT/vo" | cut -d' ' -f3)
  echo "validator par$p canary=$cn: $(grep '^node: caught up\|^node: catch-up failed' "$OUT/vo" | tr '\n' ' ')vpx=$vp par_rep=$(sum par_rep "$OUT/vo")"
  if [ "$cn" = 0 ]; then
    grep -q "^node: caught up to 1200 $H\$" "$OUT/vo" && [ "${vp%%/*}" = 1 ] && [ "$(echo "$vp" | cut -d/ -f2)" -gt 300 ] && [ "$(sum par_rep "$OUT/vo")" -gt 0 ] || { echo "validator par$p: FAIL"; fail=1; }
  elif grep -q "^node: caught up to 1200 " "$OUT/vo"; then echo "validator mirror canary: NOT caught"; fail=1; else echo "validator mirror canary: caught"; fi
done
# 8: the follower's persistent workers (node/fpx.tl)
for c in 2:0 3:0 2:1; do
  p=${c%:*}; cn=${c#*:}
  TL_VPX=1 TL_PAR=$p TL_PAR_MIN=1 TL_VPX_CANARY=$cn "$OUT/nf" < "$OUT/mix.txt" > "$OUT/fp" 2> /dev/null || true
  ok=$(sum all_ok "$OUT/fp"); fk=$(sum fpx_forks "$OUT/fp"); hd=$(sum fpx_hands "$OUT/fp"); rep=$(sum par_rep "$OUT/fp")
  echo "follower pool par$p canary=$cn: all_ok=$ok fpx_forks=$fk fpx_hands=$hd par_rep=$rep"
  if [ "$cn" = 0 ]; then
    blk "$OUT/fp" | cmp -s "$OUT/seq.blk" - && [ "$ok" = 1201 ] && [ "$fk" = 1 ] && [ "$hd" = 515 ] && [ "${rep:-0}" -gt 0 ] || { echo "follower pool par$p: FAIL"; fail=1; }
  elif [ "${ok:-0}" -lt 1201 ]; then echo "follower pool canary: caught"; else echo "follower pool canary: NOT caught"; fail=1; fi
done
# 9: the workers die with the validator (a killed one's workers kept its
# ports, so a devnet's next start failed)
V=$(cd "$OUT" && pwd)/val
procs() { for q in /proc/[0-9]*; do [ "$(readlink "$q/exe" 2> /dev/null)" = "$V" ] && echo "${q#/proc/}"; done; true; }
for c in 2:1 3:0; do
  p=${c%:*}; x=${c#*:}; PORT=$((PORT + 1))
  TL_PAR=$p TL_PAR_MIN=1 TL_VPX=$x "$V" $PORT 1111111111111111111111111111111111111111111111111111111111111111 - "$OUT/genesis.json" 1000000 < "$OUT/vmix.txt" > /dev/null 2>&1 &
  vp=$!
  i=0; while [ "$(procs | wc -l)" -le 1 ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i + 1)); done
  nb=$(procs | wc -l)
  kill -9 $vp; wait $vp 2> /dev/null || true
  i=0; while [ -n "$(procs)" ] && [ $i -lt 20 ]; do sleep 0.1; i=$((i + 1)); done
  left=$(procs | tr '\n' ' ')
  echo "pdeath par$p vpx=$x: processes before kill=$nb left=${left:-none}"
  if [ "$x" = 1 ] && [ "$nb" -le 1 ]; then echo "pdeath par$p: no worker started"; fail=1; fi
  if [ -n "$left" ]; then echo "pdeath par$p: FAIL, workers outlive the validator"; kill -9 $left 2> /dev/null; fail=1; fi
done
# 10: the expiring ring pointer prediction
gzip -dc tests/node/par/xnonce.txt.gz > "$OUT/xn.txt"
TL_PAR=0 "$OUT/nf" < "$OUT/xn.txt" > "$OUT/xs" 2> /dev/null
blk "$OUT/xs" > "$OUT/xn.blk"
for cn in 0 5 6 t5; do
  tr=1
  case $cn in t*) cn=5; tr=3;; esac
  TL_PAR=2 TL_PAR_HOT=0 TL_PAR_CANARY=$cn TL_PAR_TRUST=$tr "$OUT/nf" < "$OUT/xn.txt" > "$OUT/xp" 2> /dev/null || true
  ok=$(sum all_ok "$OUT/xp"); rep=$(sum par_rep "$OUT/xp"); run=$(sum par_run "$OUT/xp"); tru=$(sum par_trust "$OUT/xp")
  echo "xptr canary=$cn trust=$tr: all_ok=$ok par_rep=$rep par_run=$run par_trust=$tru"
  case $cn.$tr in
    0.1) blk "$OUT/xp" | cmp -s "$OUT/xn.blk" - && [ "$ok" = 707 ] && [ "$rep" = 705 ] && [ "$run" = 0 ] && [ "$tru" = 705 ] || { echo "xptr: FAIL"; fail=1; };;
    5.1) blk "$OUT/xp" | cmp -s "$OUT/xn.blk" - && [ "$ok" = 707 ] && [ "$run" = 705 ] || { echo "xptr canary 5: FAIL"; fail=1; };;
    *) if [ "${ok:-0}" -lt 707 ]; then echo "xptr canary $cn trust=$tr: caught"; else echo "xptr canary $cn trust=$tr: NOT caught"; fail=1; fi;;
  esac
done
[ $fail = 0 ] && echo "par: ok"
exit $fail
