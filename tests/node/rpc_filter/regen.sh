#!/bin/sh
# Rebuilds tests/node/rpc_filter's fixture from a fresh one-node Rust dev
# chain that mines a block per transaction (tempo node --dev without a block
# time: scripts/node-rpc/devnet.sh start with BLOCK_TIME=0) at RPC: runs
# scenario.sh, which sends TIP-20 transfers with cast (each one block) and
# filter requests in between, records every request with the head it was
# answered at and the Rust node's answer, then writes the follower input
# (genesis.sh lines, fetch-live.sh FIN=0 PRE=0 blocks, each request as a
# "J" line right after the block that was the head when Rust answered it).
# Needs cast, jq and curl.
# usage: tests/node/rpc_filter/regen.sh <rpc url> <genesis.json>   (repository root)
set -eu
RPC=$1; G=$2
D=tests/node/rpc_filter
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
[ "$(cast block-number --rpc-url "$RPC")" = 0 ] || { echo "regen: needs a fresh chain" >&2; exit 1; }
: > "$W/req"; : > "$W/resp"; : > "$W/ids"
RPC=$RPC W=$W sh "$D/scenario.sh"
N=$(cast block-number --rpc-url "$RPC")
gzip -9n < "$W/resp" > "$D/expected.jsonl.gz"
EP=$(jq -r .config.epochLength "$G")
{ sh src-tl/node/genesis.sh "$G" "$RPC" | grep -v '^G '
  echo "E $EP"
  FIN=0 PRE=0 EPOCH=$EP sh scripts/node-follow/fetch-live.sh "$RPC" 1 "$N"; } > "$W/s.txt"
# each request after the R line of the block that was the head
awk -v Q="$W/req" '
  BEGIN { while ((getline l < Q) > 0) { h = l; sub(/ .*/, "", h); sub(/^[0-9]+ /, "", l); q[h] = q[h] "J " l "\n" } }
  { print }
  $1 == "B" { b = $2 }
  $1 == "R" && (b in q) { printf "%s", q[b]; delete q[b] }' "$W/s.txt" | gzip -9n > "$D/input.txt.gz"
echo "regen: $N blocks, $(wc -l < "$W/req") requests"
