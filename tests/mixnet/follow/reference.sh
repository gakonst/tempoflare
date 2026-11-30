#!/bin/sh
# The tempolang node as a stateful follower of a Tempo devnet: the genesis
# alloc (src-tl/node/genesis.sh's C/B/A/S lines, without G and block 0's R)
# loads the full state (STATE_FILES=full), then scripts/node-follow/fetch-live.sh
# streams finalized blocks from FIRST with their finalization certificates
# (PRE=0: no prestate, so every state root is computed from genesis) into
# drivers/node_follow.tl, which prints one "blk N <hash> ... state=.. fin=.."
# line per block (state=ok: its own root equals the header's; fin=ok: its
# own certificate verified; fin=desc: it has none, and a later block's
# verified certificate finalized it over the parent-hash chain, so its line
# comes once that certificate arrived; fin=na: never proven, with a
# "fin_proof ... result=<why>" line).
# With SNAP, the follower writes a snapshot (node/snap.tl) every SNAP_EVERY
# blocks and when its block stream ends, and a (re)start resumes from it
# (its state root checked) instead of rebuilding the state from genesis.
# usage: scripts/mixnet/tl-follow.sh <genesis.json> <rpc url[,rpc url...]> [count, 0 = forever]
# env: TL_FOLLOW_BIN (a built node_follow; default: build it with STATE_FILES=full into
#      MIXNET/bin/node_follow_full), TLC (default tests/crypto/tlc.sh),
#      SNAP (a snapshot file; none by default), SNAP_EVERY (default 100),
#      fetch-live.sh's POLL / BATCH
set -eu
G=$1; RPCS=$2; COUNT=${3:-0}
R=$(cd "$(dirname "$0")/../.." && pwd)
MIXNET=${MIXNET:-$HOME/mixnet}
TLC=${TLC:-$R/tests/crypto/tlc.sh}; export TLC
BIN=${TL_FOLLOW_BIN:-$MIXNET/bin/node_follow_full}
SNAP=${SNAP:-}; SNAP_EVERY=${SNAP_EVERY:-100}
if [ ! -x "$BIN" ]; then
  mkdir -p "$(dirname "$BIN")"
  (cd "$R" && STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$BIN" >&2)
fi
EPOCH=$(jq -r .config.epochLength "$G"); export EPOCH
export PRE=0
# the first RPC of the list that answers, waiting while none does
pick() {
  n=0
  while :; do
    for u in $(echo "$RPCS" | tr , ' '); do
      if curl -sf -m 5 -X POST -H "content-type: application/json" \
          --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$u" > /dev/null; then
        RPC=$u; return 0
      fi
    done
    n=$((n + 1)); [ $n -lt 600 ] || { echo "tl-follow: no RPC at $RPCS" >&2; exit 1; }; sleep 1
  done
}
# fetch-live.sh gives up when the RPC stays down ("rpc fins failed", as when
# a fault takes out the validator it reads), which ends the follower with
# status 0 (and a snapshot); a following run (COUNT=0) starts over from the
# snapshot, on the first RPC of the list that answers, until it is stopped.
while :; do
  pick
  NEXT=1
  if [ -n "$SNAP" ] && [ -s "$SNAP" ]; then
    # the snapshot's block number: the header's third u64 (little-endian)
    NEXT=$(( $(od -An -tu8 -j16 -N8 "$SNAP" | tr -d ' ') + 1 ))
  fi
  echo "tl-follow: from block $NEXT over $RPC" >&2
  st=0
  { if [ "$NEXT" -gt 1 ]; then
      jq -r '"C \(.config.chainId)"' "$G"
    else
      sh "$R/src-tl/node/genesis.sh" "$G" "$RPC" | grep -v '^G '
    fi
    echo "E $EPOCH"
    [ -z "$SNAP" ] || echo "P $SNAP_EVERY $SNAP"
    [ "$NEXT" -le 1 ] || echo "U $SNAP"
    sh "$R/scripts/node-follow/fetch-live.sh" "$RPC" "$NEXT" "$COUNT"; } | "$BIN" || st=$?
  if [ "$st" = 9 ]; then
    echo "tl-follow: snapshot $SNAP rejected, rebuilding from genesis" >&2
    rm -f "$SNAP"; continue
  fi
  [ "$st" = 0 ] || exit "$st"
  [ "$COUNT" = 0 ] || exit 0
  echo "tl-follow: the block stream ended, starting over" >&2; sleep 5
done
