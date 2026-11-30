#!/bin/sh
# The offline block builder bench (scripts/node-build/bench.sh) at a small
# size: 600 accounts, 3 transfers each, 600 arriving before each block, one
# sender recovery worker. Every transfer must be built into a block
# (txs=1800, nothing struck or left), every block must become the tip
# (all_built=1), the recovery worker must give senders (rcw_hit > 0),
# and the full-state validator importing the built chain from genesis as a
# follower must check every block's state root (check all_ok=1).
# Then the same pipelined (PIPE=2: the selection in its own process,
# conflict groups for two TL_PAR workers executing the build, deferred
# sealing), with the same checks, and the provisional chain of deferred
# sealing (docs/ARCHITECTURE.md "Deferred sealing"), every run's chain
# imported with its roots checked:
#  - BH=1, the sealer napping up to 20 ms a block (NB_SEAL_LAG): half the
#    transfers read the parent's hash (BLOCKHASH, the EIP-2935 history
#    contract) while the executor has only a provisional one, so blocks
#    must be built again once the sealer publishes it (k_retry > 0);
#    and BH=2 pipelined without the sealer (SEAL=0);
#  - fuzz: BH=2 (depths 0 to 259) over 150 blocks of 40 transfers with
#    the sealer napping at random (NB_SEAL_LAG, NB_SEAL_SEED) and every 3rd
#    provisional block given up for a sibling with half its transactions
#    (NB_REORG; k_reorg > 0, the rest cut and built later);
#  - the sealer crashing before block 5 (NB_SEAL_KILL) or failing to seal
#    it (NB_SEAL_BAD): the executor must stop (nb fail cod=99, all_built=0,
#    k_dead=1 for the crash) rather than wait or build on a hash it lacks,
#    and the chain it printed (the sealed blocks 1 to 4) must import.
# Cold: 32,000 transfers in the pool before the first block (FEED=0) and a
# 20 ms build deadline (NB_BUILD_MS). Until a build was measured the
# selection takes at most 4,096 (propose.tl PR_COLD: the first block's
# cap=4096), so the next builds measure their cost and fill the deadline
# (max_txs of tens to hundreds). Before, the first selection took the whole
# pool, its setup spent the deadline, the block sealed one transaction,
# which measures nothing, and every later block did the same (max_txs=1).
# And warm (TL_WARM_BUILD=1, two TL_PAR workers): the builds executed by
# the persistent workers (node/vpx.tl, wm_hands > 0, none refused), with
# the same checks. Warm stale poster (TL_WM_CANARY=1: after each post a
# forked builder that had posted the generation before ends its build, as
# the validator's speculative child did beside its own build): every
# record replayed (par_rep=1800, par_late=0, par_self=0); when that ending
# left the latest generation, the workers left the build and the
# committer napped 7 times on each transaction (par_naps=12600, 8.7 s).
# Warm left (TL_WM_CANARY=2: each build left right after its post): the
# committer runs the transactions itself without waiting once the
# workers are given up (par_self > 0, at most 64 naps a block); before,
# every transaction waited its 7 naps.
# Expiring: 0x76 transfers on expiring nonces (MIX kind 4, txgen's tip20
# load), which share one nonce lane (propose.tl's loose lane). Every block
# takes the whole lane, and placing the next block's arrivals must meet
# about one entry each (lwalk <= 4 an arrival): a block's included entries
# stay linked until a selection passes them, and when pr_link_to walked
# past them from the lane's end, each arrival met all of them (lwalk
# ~360,000 for 1,800 transfers here; a third of an offline build of 80,000).
# With TL_LOOSE_KEY=0 each selection walks the loose lane for its heap key
# and halts unless the walk found its first entry's arrival, the key the
# selection takes without the walk (node/pr_lane.tl).
# usage: tests/node/build_bench/run.sh <tlc>   (a stdin build0 like seed/tlc)
# env: BUILD_BENCH_ONLY (run only the scenarios whose name contains it)
set -eu
TL0C=$1
export TL0C
# Optional diagnostic capture: a NEW absolute directory outside this checkout.
# Copy only named raw receipts and inputs, never the compiled bin-* cache.
keep=${BUILD_BENCH_KEEP_OUT:-}
if [ -n "$keep" ]; then
  case $keep in /*) ;; *) echo "build_bench: KEEP_OUT must be absolute" >&2; exit 2 ;; esac
  leaf=$(basename "$keep")
  case $leaf in .|..|/) echo "build_bench: invalid KEEP_OUT root" >&2; exit 2 ;; esac
  parent=$(cd "$(dirname "$keep")" && pwd -P)
  keep=$parent/$leaf
  root=$(cd "$(dirname "$0")/../../.." && pwd -P)
  case $keep in "$root"|"$root"/*) echo "build_bench: KEEP_OUT must be outside checkout" >&2; exit 2 ;; esac
  # mkdir (without -p) also refuses an existing directory or dangling symlink.
  mkdir -m 700 "$keep"
fi
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
scenario=0
capture() {
  [ -n "$keep" ] || return 0
  printf '%s\n' "$n" > "$d/name"
  [ "$(printf '%s\n' "$o" | wc -c)" -le 33554432 ] || { echo "build_bench: capture log exceeds 32 MiB" >&2; exit 1; }
  printf '%s\n' "$o" > "$d/bench.log"
  printf '%s\n' "$rc" > "$d/exit_code"
  for f in "$W/out" "$W/err" "$W/chain.raw" "$W/chain" "$W/check" "$W/check.err" "$W/genesis.json" "$W"/in-*; do
    [ -f "$f" ] || continue
    # Refuse oversized evidence rather than silently truncating it.
    [ "$(wc -c < "$f")" -le 33554432 ] || { echo "build_bench: capture exceeds 32 MiB: $f" >&2; exit 1; }
    cp "$f" "$d/$(basename "$f")"
  done
}
fail=0
S=${SIGNERS:-4}
skip=0
run() { # run <name> <env...>: the bench's output in $o
  n=$1; shift
  skip=0
  case $n in *"${BUILD_BENCH_ONLY:-}"*) ;; *) skip=1; return 0 ;; esac
  scenario=$((scenario + 1))
  if [ -n "$keep" ]; then
    d=$keep/$(printf '%02d' "$scenario")
    mkdir "$d"
    printf '%s\n' "$@" "W=$W" RCW=1 CHECK=1 CANARIES=1 "SIGNERS=$S" > "$d/settings"
  fi
  if o=$(env "$@" W=$W RCW=1 CHECK=1 CANARIES=1 SIGNERS=$S sh scripts/node-build/bench.sh 2>&1); then rc=0; else rc=$?; fi
  capture
  [ "$rc" = 0 ] || { echo "$o"; echo "build_bench: FAIL ($n: bench)"; exit 1; }
  echo "== $n"; echo "$o"
}
want() { # want <name> <pattern>
  [ $skip = 0 ] || return 0
  if echo "$o" | grep -q "$2"; then
    [ -z "$keep" ] || printf 'PASS %s\n' "$1" >> "$d/assertions.log"
  else
    echo "$1: FAIL"; fail=1
    [ -z "$keep" ] || printf 'FAIL %s\n' "$1" >> "$d/assertions.log"
  fi
}
B='ACCOUNTS=600 PER=3 FEED=600'
run sequential $B
want builder '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* rcw_hit=[1-9][0-9]* skip=0 cut=0 left=0$'
want check '^RESULT check all_ok=1 blocks=[1-9][0-9]* builder_r3=[01] checker_r3=0$'
run pipelined $B PIPE=2 PAR=2 TL_PAR_MIN=1
want "pipelined builder" '^RESULT pipe=2 blocks=[0-9]* txs=1800 .* all_built=1 .* sealer=1 .* k_slow=0 k_retry=[0-9]* k_bad=0 .* rcw_hit=[1-9][0-9]* skip=0 cut=0 left=0 par_blocks=[1-9]'
want "pipelined check" '^RESULT check all_ok=1 blocks=[1-9][0-9]* builder_r3=[01] checker_r3=0$'
run cold ACCOUNTS=4000 PER=8 FEED=0 BLOCKS=8 NB_BUILD_MS=20 VERBOSE=1
want "cold cap" '^nb  blk=1 .* cap=4096$'
want "cold builder" '^RESULT blocks=8 .* max_txs=[1-9][0-9]'
want "cold check" '^RESULT check all_ok=1 blocks=8 builder_r3=[01] checker_r3=0$'
run warm $B PAR=2 TL_PAR_MIN=1 TL_PAR_TIME=1 TL_WARM_BUILD=1
want "warm builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* skip=0 cut=0 left=0 .* wm_hands=[1-9][0-9]* wm_miss=0 '
want "warm check" '^RESULT check all_ok=1 blocks=[1-9][0-9]* builder_r3=[01] checker_r3=0$'
run "warm stale poster" $B PAR=2 TL_PAR_MIN=1 TL_WARM_BUILD=1 TL_WM_CANARY=1
want "warm stale poster builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* par_rep=1800 par_run=0 .* par_late=0 par_self=0 wm_hands=[1-9][0-9]* wm_miss=0 '
want "warm stale poster check" '^RESULT check all_ok=1 blocks=[1-9][0-9]* builder_r3=[01] checker_r3=0$'
run "warm left" $B PAR=2 TL_PAR_MIN=1 TL_WARM_BUILD=1 TL_WM_CANARY=2
want "warm left builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* par_self=[1-9][0-9]* wm_hands=[1-9][0-9]* wm_miss=0 '
want "warm left check" '^RESULT check all_ok=1 blocks=[1-9][0-9]* builder_r3=[01] checker_r3=0$'
if [ $skip = 0 ]; then
  nl=$(echo "$o" | sed -n 's/^RESULT blocks=\([0-9]*\) .* par_naps=\([0-9]*\) .*/\1 \2/p')
  if [ -n "$nl" ] && [ "${nl#* }" -le $((64 * ${nl% *})) ]; then echo "warm left naps: ok (blocks naps: $nl)"
  else echo "warm left naps: FAIL (blocks naps: ${nl:-none}, want naps <= 64 a block)"; fail=1; fi
fi
run expiring $B MIX="0 0 0 0 1" VALID=25 TL_LOOSE_KEY=0
want "expiring builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* skip=0 cut=0 left=0$'
want "expiring check" '^RESULT check all_ok=1 blocks=[1-9][0-9]* builder_r3=[01] checker_r3=0$'
if [ $skip = 0 ]; then
  lw=$(echo "$o" | sed -n 's/^RESULT blocks=.* txs=\([0-9]*\) .* lwalk=\([0-9]*\) .*/\1 \2/p')
  if [ -n "$lw" ] && [ "${lw#* }" -le $((4 * ${lw% *})) ]; then echo "expiring lane walk: ok (txs lwalk: $lw)"
  else echo "expiring lane walk: FAIL (txs lwalk: ${lw:-none}, want lwalk <= 4 txs)"; fail=1; fi
fi
run "parent hash" $B BH=1 PIPE=1 NB_SEAL_LAG=20000
want "parent hash builder" '^RESULT pipe=1 blocks=[0-9]* txs=1800 .* all_built=1 .* k_retry=[1-9][0-9]* k_bad=0 k_reorg=0 k_dead=0 .* skip=0 cut=0 left=0'
want "parent hash check" '^RESULT check all_ok=1 blocks=[1-9][0-9]* builder_r3=[01] checker_r3=0$'
run "unsealed depths" $B BH=2 PIPE=1 SEAL=0
want "unsealed depths builder" '^RESULT pipe=1 blocks=[0-9]* txs=1800 .* all_built=1 .* skip=0 cut=0 left=0'
want "unsealed depths check" '^RESULT check all_ok=1 blocks=[1-9][0-9]* builder_r3=[01] checker_r3=0$'
run fuzz ACCOUNTS=600 PER=10 FEED=40 BH=2 PIPE=2 PAR=2 TL_PAR_MIN=1 NB_SEAL_LAG=3000 NB_SEAL_SEED=${SEED:-1} NB_REORG=3
want "fuzz builder" '^RESULT pipe=2 blocks=[0-9]* txs=6000 .* all_built=1 .* k_bad=0 k_reorg=[1-9][0-9]* k_dead=0 .* skip=0 cut=[0-9]* left=0'
want "fuzz check" '^RESULT check all_ok=1 blocks=[1-9][0-9][0-9][0-9]* builder_r3=[01] checker_r3=0$'
run crash ACCOUNTS=600 PER=3 FEED=200 BH=2 PIPE=1 NB_SEAL_KILL=5
want "crash stop" '^nb fail blk=[0-9]* cod=99'
want "crash builder" '^RESULT pipe=1 .* all_built=0 .* k_dead=1 '
want "crash check" '^RESULT check all_ok=1 blocks=4 builder_r3=[01] checker_r3=0$'
run "bad seal" ACCOUNTS=600 PER=3 FEED=200 BH=2 PIPE=2 PAR=2 TL_PAR_MIN=1 NB_SEAL_BAD=5
want "bad seal stop" '^nb fail blk=[0-9]* cod=99'
want "bad seal builder" '^RESULT pipe=2 .* all_built=0 .* k_bad=[1-9][0-9]* k_reorg=0 k_dead=0 '
want "bad seal check" '^RESULT check all_ok=1 blocks=4 builder_r3=[01] checker_r3=0$'
[ $fail = 0 ] && echo "build_bench: ok"
exit $fail
