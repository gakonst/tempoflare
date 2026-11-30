#!/bin/sh
# Parallel replay: blocks after a base state in JOBS chunks at once, the way
# tempo re-execute splits its range into tasks over the state its import
# stored. The base is loaded once: one follower reads the genesis (default:
# mainnet blocks 1..LAST, the block file bench-rust.sh fetches) or a
# snapshot (TLSNAP with B=<its block>: blocks B+1..B+LAST, bench-later.sh's
# files), then forks one child per chunk (X lines, drivers/node_follow.tl),
# each sharing the loaded state copy on write; chunk k > 0 first applies
# the delta of the blocks before its start (what changed since the base,
# checked against that block's state root: snapshot_root=ok). Every chunk
# checks every block's state root, receipts root, bloom and gas, and links
# its first block to the delta's block hash.
#  1. prep (untimed, like tempo import): one follower over the whole range
#     writes a delta every C = ceil(LAST / JOBS) blocks past the base
#     ("P C <path> 2") with each one's byte offset in the file (yoff=);
#     kept in $W/par while the binary, the base, the file and C stay the
#     same.
#  2. timed: the base, then the chunks; wall_ms from the start to the last
#     chunk's exit (the load included), par_ms from the first fork to the
#     last exit, load_ms the snapshot's load; the fastest par_ms of RUNS.
# usage: scripts/node-replay/bench-par.sh <tlc> [LAST]   (from the repo root)
# env: W      work directory (default target/bench-rust, shared with
#             bench-rust.sh, whose block file it uses)
#      BLOCKS the block file (default $W/blocks-LAST.rlp)
#      TLSNAP a follower snapshot of block B, B its block
#      FOLLOW_BIN a built follower (default: built here with STATE_FILES=full)
#      JOBS   chunks and processes (default nproc; at most 64)
#      RUNS   timed runs (default 3)
#      LOADW  workers building the snapshot's tries ("U <path> <n>",
#             default JOBS; 0 one process)
#      PIPE   instead of chunks: pipelined verification ("O PIPE <log> JOBS":
#             one executor deferring the root to every PIPE-th block and
#             forking a verifier there for the next PIPE blocks, at most
#             JOBS at once); wall_ms of the whole run, executor_ms its own;
#             needs no prep
set -eu
TLC=$1; LAST=${2:-999999}
R=$(cd "$(dirname "$0")/../.." && pwd)
W=${W:-$R/target/bench-rust}; JOBS=${JOBS:-$(nproc)}; RUNS=${RUNS:-3}; BIN=${FOLLOW_BIN:-}
LOADW=${LOADW:-$JOBS}; PIPE=${PIPE:-}
F=${BLOCKS:-$W/blocks-$LAST.rlp}
[ -s "$F" ] || { echo "bench-par: no block file $F (scripts/node-replay/bench-rust.sh fetches it)" >&2; exit 1; }
B=${B:-0}
[ -z "${TLSNAP:-}" ] || [ "$B" != 0 ] || { echo "bench-par: TLSNAP needs B=<its block>" >&2; exit 1; }
mkdir -p "$W/par"
if [ -z "$BIN" ]; then
  BIN=$W/node_follow
  [ -x "$BIN" ] || (cd "$R" && STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$BIN") >&2
fi
ms() { echo $(( $(date +%s%N) / 1000000 )); }
gzip -dc "$R/tests/node/vectors/presto_genesis.txt.gz" | awk '/^B [1-9]/ { exit } { print }' > "$W/genesis.txt"
# the base: the genesis (block 0, counted in every chunk's summary) or the
# snapshot
if [ -n "${TLSNAP:-}" ]; then
  base() { awk '/^[CEV] / { print }' "$W/genesis.txt"; echo "Q 1000000000 1"; echo "U $TLSNAP $LOADW"; }
  G0=0
else
  base() { cat "$W/genesis.txt"; echo "Q 1000000000 1"; }
  G0=1
fi
if [ -n "$PIPE" ]; then
  # pipelined: one executor (roots every PIPE blocks) and its verifiers
  best=
  i=1
  while [ "$i" -le "$RUNS" ]; do
    rm -rf "$W/par/v"; mkdir -p "$W/par/v"
    t0=$(ms)
    { base; echo "O $PIPE $W/par/v/v $JOBS"; echo "Y $F 0 $LAST"; } | "$BIN" > "$W/par/pipe.log" 2>&1 \
      || { echo "bench-par: pipe exit $?" >&2; grep '^pipe ' "$W/par/pipe.log" >&2; exit 1; }
    t=$(( $(ms) - t0 ))
    ab=$(cat "$W/par/v"/v.* | awk '/^summary/ { for (i = 1; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "blocks") b += kv[2]; if (kv[1] == "all_ok") a += kv[2] } } END { print a + 0, b + 0 }')
    [ "$ab" = "$LAST $LAST" ] || { echo "bench-par: verifiers all_ok/blocks $ab of $LAST" >&2; exit 1; }
    ex=$(grep '^summary ' "$W/par/pipe.log" | tail -1 | tr ' ' '\n' | sed -n 's/^wall_ms=//p')
    echo "tl pipe run $i: every=$PIPE jobs=$JOBS blocks=$LAST wall_ms=$t executor_ms=$ex $(grep '^pipe ' "$W/par/pipe.log")"
    if [ -z "$best" ] || [ "$t" -lt "$best" ]; then best=$t; fi
    i=$((i + 1))
  done
  echo "tl pipe every=$PIPE jobs=$JOBS: wall_ms=$best"
  exit 0
fi
C=$(( (LAST + JOBS - 1) / JOBS ))
stamp="$B $LAST $C $(wc -c < "$F") $(cksum < "$BIN") ${TLSNAP:-}"
if [ "$(cat "$W/par/stamp" 2> /dev/null)" != "$stamp" ]; then
  rm -f "$W/par/stamp" "$W/par/d."*
  t0=$(ms)
  { base; echo "P $C $W/par/d 2"; echo "Y $F 0 $LAST"; } | "$BIN" > "$W/par/prep.log" 2>&1 \
    || { echo "bench-par: prep exit $?" >&2; grep -v '^fin_identity' "$W/par/prep.log" | tail -3 >&2; exit 1; }
  echo "tl prep (deltas every $C blocks): wall_ms=$(( $(ms) - t0 ))"
  sed -n 's/^snapshot \([0-9]*\) .* yoff=\([0-9]*\).*/\1 \2/p' "$W/par/prep.log" > "$W/par/yoff"
  echo "$stamp" > "$W/par/stamp"
fi
off() { awk -v n="$1" '$1 == n { print $2 }' "$W/par/yoff"; }
count() { a=$(( $1 * C )); if [ $(( a + C )) -le "$LAST" ]; then echo "$C"; else echo $(( LAST - a )); fi; }
{
  base
  k=0
  while [ "$k" -lt "$JOBS" ]; do
    a=$(( B + k * C )); n=$(count $k)
    if [ "$k" = 0 ]; then echo "X $W/par/c$k.log - $F 0 $n"; else
      o=$(off "$a"); [ -n "$o" ] || { echo "bench-par: no delta at block $a" >&2; exit 1; }
      echo "X $W/par/c$k.log $W/par/d.$a $F $o $n"
    fi
    k=$((k + 1))
  done
} > "$W/par/run.in"
best=
i=1
while [ "$i" -le "$RUNS" ]; do
  t0=$(ms)
  "$BIN" < "$W/par/run.in" > "$W/par/run.log" 2>&1 || { echo "bench-par: run exit $?" >&2; grep '^par ' "$W/par/run.log" >&2; exit 1; }
  t=$(( $(ms) - t0 ))
  k=0; gas=0
  while [ "$k" -lt "$JOBS" ]; do
    n=$(( $(count $k) + G0 ))
    s=$(grep '^summary ' "$W/par/c$k.log" | tail -1)
    v() { echo "$s" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
    [ "$(v all_ok)" = "$n" ] || { echo "bench-par: chunk $k: all_ok=$(v all_ok) of $n" >&2; grep -v '^fin_identity' "$W/par/c$k.log" | tail -3 >&2; exit 1; }
    [ "$k" = 0 ] || grep -q 'snapshot_root=ok' "$W/par/c$k.log" || { echo "bench-par: chunk $k: delta root" >&2; exit 1; }
    gas=$(( gas + $(v gas_used) ))
    k=$((k + 1))
  done
  pm=$(sed -n 's/^par .* wall_ms=\([0-9]*\).*/\1/p' "$W/par/run.log")
  lus=$(sed -n 's/^snapshot_load .* us=\([0-9]*\).*/\1/p' "$W/par/run.log"); lus=${lus:-0}
  echo "tl par run $i: jobs=$JOBS blocks=$LAST wall_ms=$t par_ms=$pm load_ms=$(( lus / 1000 )) mgas_per_s=$(awk -v g="$gas" -v t="$pm" 'BEGIN { printf "%.2f", g / t / 1000 }')"
  if [ -z "$best" ] || [ "$pm" -lt "$best" ]; then best=$pm; bw=$t; fi
  i=$((i + 1))
done
echo "tl par $JOBS jobs: par_ms=$best wall_ms=$bw"
