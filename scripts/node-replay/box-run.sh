#!/bin/sh
# Mainnet replay and live follow on a box (after box-setup.sh), from the
# repository root:
#   scripts/node-replay/box-run.sh [last block|head]
# drives scripts/node-replay/run.sh with the full-state follower and
# SENDERS sender-recovery workers, chaining snapshots through $D/snap.bin:
#   START=resume (default) resumes from $D/snap.bin, or replays from the
#     genesis when there is none;
#   START=tempo first converts tempo's newest mainnet snapshot into
#     $D/snap.bin when it is missing (scripts/node-replay/tempo-snap.sh),
#     so the follower starts near the head.
# Blocks come from RPC: the local tempo node box-setup.sh NODE=1 started
# (waited for while it downloads) when $D/node.log exists, else
# https://rpc.tempo.xyz with its batch limits (REQ 50, JOBS 8). Within
# LIVE_GAP blocks of the head (run.sh) it follows LIVE_RPC (default
# https://rpc.tempo.xyz, which serves consensus_getFinalization) with
# FOLLOW=1: one blk line per finalized block with its certificate checked
# (fin=ok), its state root, receipts and gas (ok), import time (us) and lag
# behind the block's timestamp (lag_ms), and a summary every 100.
# The follower's log is $D/A.log (its first line the run line of
# scripts/run-id.sh, its last "exit=<status> <time>"). Every snapshot
# written is copied to $D/snaps/snap-<block>.bin, the newest KEEP.
# env: D (default /data), START, RPC, LIVE_RPC, FOLLOW (default 1),
#      NET (presto, default: mainnet; moderato: the testnet, its RPC
#      https://rpc.moderato.tempo.xyz and CHAIN=moderato for tempo-snap.sh),
#      SENDERS (default 4), JOBS, REQ, SNAP_EVERY (default 250000), EVERY
#      (default 100000), KEEP (default 4), LIVE_GAP, BATCH (fetch-live.sh),
#      KEEP_DATADIR=1 keeps tempo-snap.sh's datadir (its KEEP)
# helpers (no network; tests/node/replaybox):
#   box-run.sh block <snapshot>               the snapshot's block number
#   box-run.sh keep <snapshot> <dir> <n>      copy it to <dir>/snap-<block>.bin
#                                             and keep the newest n there
set -eu
block() { od -An -tu8 -j16 -N8 "$1" 2> /dev/null | tr -d ' '; }
keep() { # snapshot dir n
  b=$(block "$1"); [ -n "$b" ] || return 0
  [ -e "$2/snap-$b.bin" ] || { cp "$1" "$2/snap-$b.tmp" && mv "$2/snap-$b.tmp" "$2/snap-$b.bin"; }
  ls -1 "$2" | sed -n 's/^snap-\([0-9]*\)\.bin$/\1/p' | sort -n | head -n -"$3" | while read -r o; do rm -f "$2/snap-$o.bin"; done
}
case ${1:-} in
block) block "$2"; exit 0 ;;
keep) keep "$2" "$3" "$4"; exit 0 ;;
esac
LAST=${1:-head}
D=${D:-/data}; START=${START:-resume}; FOLLOW=${FOLLOW:-1}; KEEP=${KEEP:-4}
NET=${NET:-presto}; export NET
case $NET in
presto) PUB=https://rpc.tempo.xyz; CHAIN=mainnet ;;
moderato) PUB=https://rpc.moderato.tempo.xyz; CHAIN=moderato ;;
*) echo "box-run: unknown NET $NET" >&2; exit 64 ;;
esac
rpc() { curl -s -m 30 -X POST -H 'content-type: application/json' --data "$2" "$1"; }
if [ -z "${RPC:-}" ]; then
  if [ -e "$D/node.log" ]; then
    RPC=http://127.0.0.1:8545
    until rpc $RPC '{"jsonrpc":"2.0","id":1,"method":"debug_getRawBlock","params":["0x1"]}' | grep -q '"result":"0x'; do sleep 5; done
    JOBS=${JOBS:-12}; REQ=${REQ:-200}
  else
    RPC=$PUB; JOBS=${JOBS:-8}; REQ=${REQ:-50}
  fi
fi
export JOBS REQ
export LIVE_RPC=${LIVE_RPC:-$PUB}
mkdir -p "$D/snaps"
# the run line (scripts/run-id.sh) heads A.log and is kept in $D/runs.txt
sh scripts/run-id.sh "$D/runs.txt" > "$D/A.log"
cat "$D/A.log" >&2
if [ "$START" = tempo ] && [ ! -s "$D/snap.bin" ]; then
  W=$D/tempo-snap CHAIN=$CHAIN KEEP=${KEEP_DATADIR:-0} sh scripts/node-replay/tempo-snap.sh "$D/tempo-bin" "$D/bin/node_snapconv" "$D/snap.bin" > "$D/tempo-snap.txt" 2> "$D/tempo-snap.log"
fi
echo "box-run: rpc $RPC live $LIVE_RPC start $(block "$D/snap.bin" || :) last $LAST $(date +%s)" >&2
( while sleep 20; do [ ! -s "$D/snap.bin" ] || keep "$D/snap.bin" "$D/snaps" "$KEEP"; done ) &
KP=$!
trap 'kill $KP 2> /dev/null' EXIT
st=0
SNAP=$D/snap.bin SNAP_EVERY=${SNAP_EVERY:-250000} EVERY=${EVERY:-100000} FOLLOW_BIN=$D/bin/node_follow \
  SENDERS=${SENDERS:-4} SBIN=$D/bin/node_senders \
  sh scripts/node-replay/run.sh none "$RPC" "$LAST" "$FOLLOW" >> "$D/A.log" 2>&1 || st=$?
[ ! -s "$D/snap.bin" ] || keep "$D/snap.bin" "$D/snaps" "$KEEP"
echo "exit=$st $(date +%s)" >> "$D/A.log"
exit "$st"
