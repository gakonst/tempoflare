#!/bin/sh
# Import speed of tl against the Rust tempo node, same blocks, same box:
# mainnet blocks 1..LAST as one file of block RLPs (the file tempo import
# takes; the follower's Y line), imported by the follower from presto's
# genesis with every state root, receipts root, bloom and gas checked, on
# one pinned core (the fastest of RUNS runs); then tempo on the same file:
# import (all stages) into a fresh datadir, and re-execute of blocks
# 1..LAST with one task (pinned) and with its default task count (neither
# computes state roots); and tl in PAR chunks at once, forked from one
# follower over one loaded state (scripts/node-replay/bench-par.sh), against
# re-execute's default task count. Prints one line per run and the ratios.
# usage: scripts/node-replay/bench-rust.sh <tlc> [LAST]   (from the repo
#        root; default 999999; <tlc> as for scripts/node-replay/run.sh,
#        e.g. tests/crypto/tlc.sh)
# env: W      work directory (default target/bench-rust): the block file,
#             tempo's datadir and the logs stay there
#      CACHE  fetch.sh's chunk cache (default $W/cache)
#      RPC    (default https://rpc.tempo.xyz)
#      TEMPO  a tempo binary (default: release TEMPO_VERSION, downloaded)
#      TEMPO_VERSION (default 1.18.3)
#      FOLLOW_BIN a built follower (default: built here with STATE_FILES=full)
#      CPU    the core single-core runs are pinned to (default 2)
#      BLOCKS an existing file of blocks 1..LAST (default: fetched)
#      RUNS   follower runs (default 3); RUST=0 skips tempo
#      PAR    chunks for the parallel tl run (default nproc; 0 skips it)
set -eu
TLC=$1; LAST=${2:-999999}; N=$(( LAST + 1 ))
R=$(cd "$(dirname "$0")/../.." && pwd)
W=${W:-$R/target/bench-rust}; CACHE=${CACHE:-$W/cache}; RPC=${RPC:-https://rpc.tempo.xyz}
TV=${TEMPO_VERSION:-1.18.3}; CPU=${CPU:-2}; RUNS=${RUNS:-3}; BIN=${FOLLOW_BIN:-}
mkdir -p "$W"
pin() { if command -v taskset > /dev/null; then taskset -c "$CPU" "$@"; else "$@"; fi; }
ms() { echo $(( $(date +%s%N) / 1000000 )); }
if [ -z "$BIN" ]; then
  BIN=$W/node_follow
  (cd "$R" && STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$BIN") >&2
fi
F=${BLOCKS:-$W/blocks-$LAST.rlp}
if [ ! -s "$F" ]; then
  # "R 0x<hex>" lines to bytes
  CACHE=$CACHE sh "$R/scripts/node-replay/fetch.sh" "$RPC" 1 "$LAST" \
    | cut -c3- | sed 's/^0x//' | tr -d '\n' | tr a-f A-F | basenc --base16 -d > "$F.tmp"
  mv "$F.tmp" "$F"
fi
gzip -dc "$R/tests/node/vectors/presto_genesis.txt.gz" | awk '/^B [1-9]/ { exit } { print }' > "$W/genesis.txt"
best=
i=1
while [ "$i" -le "$RUNS" ]; do
  { cat "$W/genesis.txt"; echo "Q 100000 1"; echo "Y $F"; } | pin "$BIN" > "$W/tl.log" 2>&1 || { echo "bench: follower exit $?" >&2; tail -3 "$W/tl.log" >&2; exit 1; }
  s=$(grep '^summary ' "$W/tl.log" | tail -1)
  v() { echo "$s" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  [ "$(v all_ok)" = "$N" ] || { echo "bench: all_ok=$(v all_ok) of $N blocks (genesis and 1..$LAST)" >&2; exit 1; }
  echo "tl run $i: blocks=$LAST wall_ms=$(v wall_ms) blocks_per_s=$(( $(v blocks_per_s_x100) / 100 )) mgas_per_s=$(v mgas_per_s_x100 | awk '{ printf "%.2f", $1 / 100 }')"
  if [ -z "$best" ] || [ "$(v wall_ms)" -lt "$best" ]; then best=$(v wall_ms); fi
  i=$((i + 1))
done
echo "tl: wall_ms=$best"
PAR=${PAR:-$(nproc)}; par=
if [ "$PAR" != 0 ]; then
  W=$W BLOCKS=$F FOLLOW_BIN=$BIN JOBS=$PAR RUNS=$RUNS sh "$R/scripts/node-replay/bench-par.sh" "$TLC" "$LAST" > "$W/par.out"
  cat "$W/par.out"
  par=$(sed -n 's/^tl par .* wall_ms=//p' "$W/par.out")
fi
[ "${RUST:-1}" != 0 ] || exit 0
TEMPO=${TEMPO:-}
if [ -z "$TEMPO" ]; then
  TEMPO=$W/tempo-$TV
  if [ ! -x "$TEMPO" ]; then
    curl -sfL "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$TV/tempo-v$TV-x86_64-unknown-linux-gnu.tar.gz" | tar xz -C "$W"
    mv "$W/tempo-v$TV-x86_64-unknown-linux-gnu" "$TEMPO"
  fi
fi
rm -rf "$W/rdb"
t0=$(ms); "$TEMPO" import --chain mainnet --datadir "$W/rdb" "$F" > "$W/import.log" 2>&1; ti=$(( $(ms) - t0 ))
echo "tempo import: wall_ms=$ti"
t0=$(ms); pin "$TEMPO" re-execute --chain mainnet --datadir "$W/rdb" --from 1 --to "$LAST" --num-tasks 1 > "$W/reexec1.log" 2>&1; t1=$(( $(ms) - t0 ))
echo "tempo re-execute 1 task: wall_ms=$t1"
t0=$(ms); "$TEMPO" re-execute --chain mainnet --datadir "$W/rdb" --from 1 --to "$LAST" > "$W/reexec.log" 2>&1; tn=$(( $(ms) - t0 ))
echo "tempo re-execute $(nproc) cores: wall_ms=$tn"
awk -v tl="$best" -v i="$ti" -v a="$t1" -v b="$tn" 'BEGIN { printf "tempo/tl wall: import %.2fx, re-execute 1 task %.2fx, re-execute all cores %.2fx\n", i / tl, a / tl, b / tl }'
[ -z "$par" ] || awk -v p="$par" -v b="$tn" -v j="$PAR" 'BEGIN { printf "tempo re-execute all cores / tl %d chunks: %.2fx\n", j, b / p }'
