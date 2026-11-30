#!/bin/sh
# Follows the local devnet (scripts/node-devnet/start.sh) with the tempolang
# live follower: builds drivers/node_follow.tl (scripts/node-follow/build.sh,
# same build env) and feeds it the devnet's chain id and epoch length from
# its genesis.json, with its hardfork schedule as V lines (EPOCH for fetch-live.sh's K line too), then scripts/node-follow/fetch-live.sh (finalized blocks
# with their consensus_getFinalization certificates, prestate per block).
# usage: scripts/node-devnet/follow.sh <tlc> [rpc url] [first|head] [count, 0 = forever]
# env: DEVNET (default ~/devnet), FOLLOW_BIN (reuse a built driver), and
#      fetch-live.sh's POLL / BATCH / PRE / FIN
set -eu
TLC=$1; RPC=${2:-http://127.0.0.1:8005}; FIRST=${3:-1}; COUNT=${4:-0}
DEVNET=${DEVNET:-$HOME/devnet}; G=$DEVNET/localnet/genesis.json
D=$(dirname "$0")/../node-follow
BIN=${FOLLOW_BIN:-}
EPOCH=$(jq -r .config.epochLength "$G"); export EPOCH
if [ -z "$BIN" ]; then BIN=$(mktemp -d)/node_follow; sh "$D/build.sh" "$TLC" "$BIN" >&2; fi
{ jq -r '"C \(.config.chainId)", "E \(.config.epochLength)"' "$G"
  sh "$(dirname "$0")/../../src-tl/node/forks.sh" "$G"
  sh "$D/fetch-live.sh" "$RPC" "$FIRST" "$COUNT"; } | "$BIN"
