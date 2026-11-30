#!/bin/sh
# The tempolang follower fed by Tempo's devp2p network instead of an RPC:
# net/p2p_fetch.tl dials the peers (eth/68 for headers and bodies, tempo/1
# for the finalization certificates every tempo node gossips) and streams
# the finalized blocks, each certified one with its "Z" certificate, into
# drivers/node_follow.tl built with the full state (STATE_FILES=full), which
# executes every block, checks its roots and verifies the certificates
# (fin=ok; fin=desc for a block finalized through a later one's).
# From genesis (no SNAP file yet): block 0 comes from the peers too and the
# genesis alloc (src-tl/node/genesis.sh over that block) loads the state,
# with the genesis extra data as epoch 0's identity (K); from a snapshot
# (SNAP, or START, a snapshot to resume from once): its child onwards.
# usage: scripts/node-follow/p2p.sh <genesis.json> <enode,enode,...> [count, 0 = forever]
# env: SECS (stop after that many seconds; default 0, never), FOLLOW_BIN (a built
#      node_follow; default: built with STATE_FILES=full into W), FETCH (a
#      built p2p_fetch), TLC (default tests/crypto/tlc.sh), TL0C (the seed),
#      W (work directory, default a fresh one), SNAP / SNAP_EVERY (write a
#      snapshot every SNAP_EVERY blocks, default 1000, and at the end; a
#      later run resumes from it), START, GENESIS (genesis hash hex, default
#      -: the first peer's; block 0 is checked against the alloc either way),
#      BATCH (blocks a request, default 256), QUIET (1: replay-style output,
#      a blk line only for a block that is not all ok)
set -eu
G=$1; PEERS=$2; COUNT=${3:-0}
R=$(cd "$(dirname "$0")/../.." && pwd)
TLC=${TLC:-$R/tests/crypto/tlc.sh}; TL0C=${TL0C:-$R/seed/tlc}
W=${W:-$(mktemp -d)}; mkdir -p "$W"
SECS=${SECS:-0}; SNAP=${SNAP:-}; SNAP_EVERY=${SNAP_EVERY:-1000}; START=${START:-}
GENESIS=${GENESIS:--}; BATCH=${BATCH:-256}
BIN=${FOLLOW_BIN:-$W/node_follow_full}; FETCH=${FETCH:-$W/p2p_fetch}
[ -x "$BIN" ] || (cd "$R" && STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$BIN" >&2)
[ -x "$FETCH" ] || sh "$R/scripts/node-follow/build-p2p.sh" "$TL0C" "$FETCH" >&2
NET=$(jq -r .config.chainId "$G")
EPOCH=$(jq -r '.config.epochLength // 21600' "$G")
FORKS=$(jq -r '.config | to_entries[] | select((.key | test("(Block|Time)$")) and (.value | type == "number"))
  | (if (.key | test("Time$")) then "t" else "b" end) + (.value | tostring)' "$G" | paste -sd, -)
FORKS=${FORKS:--}
RESUME=
if [ -n "$SNAP" ] && [ -s "$SNAP" ]; then RESUME=$SNAP; elif [ -n "$START" ]; then RESUME=$START; fi
if [ -n "$RESUME" ]; then
  # the snapshot's block number: the header's third u64 (little-endian)
  NEXT=$(( $(od -An -tu8 -j16 -N8 "$RESUME" | tr -d ' ') + 1 ))
else
  NEXT=1
  # (it stops at the first certified block from 0: keep block 0's lines)
  "$FETCH" "$GENESIS" "$NET" "$FORKS" 0 "$PEERS" 120 1 2> "$W/block0.log" | awk '/^B / { if (b++) exit } { print }' > "$W/block0"
  grep -q '^R ' "$W/block0" || { echo "p2p: no block 0 from the peers" >&2; tail -n 3 "$W/block0.log" >&2; exit 1; }
fi
echo "p2p: from block $NEXT over $(echo "$PEERS" | tr , '\n' | wc -l) peers" >&2
{ if [ -n "$RESUME" ]; then
    echo "C $NET"
  else
    sh "$R/src-tl/node/genesis.sh" "$G" "$W/block0" | grep -v '^G '
    echo "K $(jq -r .extraData "$G")"
  fi
  echo "E $EPOCH"
  [ "${QUIET:-0}" = 0 ] || echo "Q 0 0"
  [ -z "$SNAP" ] || echo "P $SNAP_EVERY $SNAP"
  [ -z "$RESUME" ] || echo "U $RESUME"
  "$FETCH" "$GENESIS" "$NET" "$FORKS" "$NEXT" "$PEERS" "$SECS" "$COUNT" "$BATCH"; } | "$BIN"
