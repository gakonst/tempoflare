#!/bin/sh
# From-genesis replay of a Tempo chain with the tempolang node, then live
# following: one drivers/node_follow.tl process built with the full state
# (STATE_FILES=full) gets the genesis (tests/node/vectors/<net>_genesis.txt.gz:
# chainspec header and alloc, block 0), a Q line (replay mode: summary every
# EVERY blocks, a blk line only for a block not all ok, stop at the first),
# then every block from 1 through the head (scripts/node-replay/fetch.sh),
# catching up until it is within LIVE_GAP blocks of the head, then an L line
# (one blk line per block) and scripts/node-follow/fetch-live.sh (finalized
# blocks with their certificates, verified against the network identity the
# follower learned from the boundary blocks it replayed).
# Every block's state root, receipts root, bloom and gas must match.
# usage: scripts/node-replay/run.sh <tlc> <rpc url> [last block|head] [follow: 1|0]
# env: NET (presto, default; moderato), EVERY (default 100000), LIVE_GAP
#      (default 2000), FOLLOW_BIN (a built follower), JOBS, CHUNK, CACHE (fetch.sh)
#      ROOT_EVERY: check the state root only on blocks divisible by it and at
#      the end (default 1: every block; see drivers/node_follow.tl's Q line)
#      SNAP: a snapshot file (src-tl/node/snap.tl): written every SNAP_EVERY
#      blocks (default 50000), at the end, and at a stop on a bad block that
#      committed nothing (its parent); when SNAP exists at start the replay
#      resumes from it (its state root checked) and fetches from its block + 1.
#      LIVE_RPC: the RPC followed live (default the same RPC)
#      SENDERS: n > 0 recovers the senders of the replayed blocks in n
#      drivers/node_senders.tl processes beside the follower
#      HTTP: serve the JSON-RPC on 127.0.0.1:<HTTP> (an H line; scripts/node-rpc/bench.sh)
#      (scripts/node-replay/senders.sh; SBIN: a built one); default 0.
set -eu
TLC=$1; RPC=$2; LAST=${3:-head}; FOLLOW=${4:-1}
D=$(dirname "$0"); R=$D/../..
NET=${NET:-presto}; EVERY=${EVERY:-100000}; LIVE_GAP=${LIVE_GAP:-2000}
BIN=${FOLLOW_BIN:-}
if [ -z "$BIN" ]; then BIN=$(mktemp -d)/node_follow; STATE_FILES=full sh "$R/scripts/node-follow/build.sh" "$TLC" "$BIN" >&2; fi
SNAP=${SNAP:-}; SNAP_EVERY=${SNAP_EVERY:-50000}
SENDERS=${SENDERS:-0}; SBIN=${SBIN:-}
if [ "$SENDERS" -gt 0 ] && [ -z "$SBIN" ]; then SBIN=$(mktemp -d)/node_senders; sh "$D/senders.sh" build "$TLC" "$SBIN"; fi
fetch() {
  if [ "$SENDERS" -gt 0 ]; then sh "$D/fetch.sh" "$@" | sh "$D/senders.sh" run "$SBIN" "$SENDERS"; else sh "$D/fetch.sh" "$@"; fi
}
NEXT=1
if [ -n "$SNAP" ] && [ -f "$SNAP" ]; then
  # the snapshot's block number: the header's third u64 (little-endian)
  NEXT=$(( $(od -An -tu8 -j16 -N8 "$SNAP" | tr -d ' ') + 1 ))
  echo "replay: resuming from $SNAP at block $NEXT" >&2
fi
head_num() { printf '%d' "$(curl -sf -m 30 -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$RPC" | jq -r .result)"; }
{
  if [ "$NEXT" -gt 1 ]; then
    gzip -dc "$R/tests/node/vectors/${NET}_genesis.txt.gz" | awk '/^[CEV] / { print } /^B / { exit }'
  else
    gzip -dc "$R/tests/node/vectors/${NET}_genesis.txt.gz" | awk '/^B [1-9]/ { exit } { print }'
  fi
  echo "Q $EVERY 1 ${ROOT_EVERY:-1}"
  if [ -n "$SNAP" ]; then echo "P $SNAP_EVERY $SNAP"; fi
  if [ -n "${HTTP:-}" ]; then echo "H $HTTP"; fi
  if [ "$NEXT" -gt 1 ]; then echo "U $SNAP"; fi
  while :; do
    H=$(head_num)
    if [ "$LAST" != head ] && [ "$H" -gt "$LAST" ]; then H=$LAST; fi
    if [ "$NEXT" -le "$H" ]; then
      echo "replay: fetching $NEXT..$H" >&2
      fetch "$RPC" "$NEXT" "$H"
      NEXT=$((H + 1))
    fi
    if [ "$LAST" != head ] && [ "$NEXT" -gt "$LAST" ]; then break; fi
    if [ $(( $(head_num) - NEXT )) -lt "$LIVE_GAP" ]; then
      [ "$FOLLOW" = 1 ] || break
      echo "replay: following live from $NEXT" >&2
      echo "L"
      PRE=0 FIN=1 sh "$R/scripts/node-follow/fetch-live.sh" "${LIVE_RPC:-$RPC}" "$NEXT" 0
      break
    fi
  done
} | "$BIN"
