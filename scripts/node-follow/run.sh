#!/bin/sh
# Follows Tempo mainnet with the tempolang node: builds drivers/node_follow.tl
# and pipes fetch-live.sh into it, one line per block, a summary every 100
# (a block finalized only through a descendant's certificate prints, with
# fin=desc, once that certificate verified; see drivers/node_follow.tl).
# usage: scripts/node-follow/run.sh <tlc> <rpc url> [first|head] [count, 0 = forever]
# (build env as scripts/node-follow/build.sh; FOLLOW_BIN= reuses a built driver;
# WITNESS=1 fetches witnesses so state= checks the state root, and sends
# the follower's proof_miss lines back to fetch-live.sh (PROOFS) for
# upstream's proof nodes)
set -eu
TLC=$1; RPC=$2; FIRST=${3:-head}; COUNT=${4:-0}
D=$(dirname "$0")
export TLC   # fetch-live.sh builds its state tools with it (WITNESS=1)
BIN=${FOLLOW_BIN:-}
if [ -z "$BIN" ]; then BIN=$(mktemp -d)/node_follow; sh "$D/build.sh" "$TLC" "$BIN" >&2; fi
if [ "${WITNESS:-0}" = 1 ]; then
  PROOFS=${PROOFS:-$(mktemp -d)/proof_miss}; : >> "$PROOFS"; export PROOFS
  sh "$D/fetch-live.sh" "$RPC" "$FIRST" "$COUNT" | "$BIN" |
    awk -v F="$PROOFS" '/^proof_miss / { print >> F; fflush(F) } { print; fflush() }'
else
  sh "$D/fetch-live.sh" "$RPC" "$FIRST" "$COUNT" | "$BIN"
fi
