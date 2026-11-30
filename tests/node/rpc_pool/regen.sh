#!/bin/sh
# Rebuilds a tests/node/rpc_pool fixture from a fresh one-node Rust dev chain
# at RPC: runs the scenario (scenario.sh by default: a chain that mines a
# block per pending transaction, scripts/node-rpc/devnet.sh start with
# BLOCK_TIME=0; idle/scenario.sh: one that mines nothing, BLOCK_TIME=3600s),
# which sends raw transactions (cast mktx) with eth_sendRawTransaction and
# asks the pool and pending filters in between, records every request with
# the head it was answered at and the Rust node's answer, then writes the
# follower input into the scenario's directory as
# tests/node/rpc_filter/regen.sh does. Needs cast, jq and curl.
# usage: tests/node/rpc_pool/regen.sh <rpc url> <genesis.json> [scenario]   (repository root)
set -eu
RPC=$1; G=$2
SC=${3:-tests/node/rpc_pool/scenario.sh}
D=$(dirname "$SC")
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
[ "$(cast block-number --rpc-url "$RPC")" = 0 ] || { echo "regen: needs a fresh chain" >&2; exit 1; }
: > "$W/req"; : > "$W/resp"; : > "$W/ids"
RPC=$RPC W=$W sh "$SC"
N=$(cast block-number --rpc-url "$RPC")
gzip -9n < "$W/resp" > "$D/expected.jsonl.gz"
EP=$(jq -r .config.epochLength "$G")
{ sh src-tl/node/genesis.sh "$G" "$RPC" | grep -v '^G '
  echo "E $EP"
  [ "$N" = 0 ] || FIN=0 PRE=0 EPOCH=$EP sh scripts/node-follow/fetch-live.sh "$RPC" 1 "$N"; } > "$W/s.txt"
awk -v Q="$W/req" '
  BEGIN { while ((getline l < Q) > 0) { h = l; sub(/ .*/, "", h); sub(/^[0-9]+ /, "", l); q[h] = q[h] "J " l "\n" } }
  { print }
  $1 == "B" { b = $2 }
  $1 == "R" && (b in q) { printf "%s", q[b]; delete q[b] }' "$W/s.txt" | gzip -9n > "$D/input.txt.gz"
echo "regen: $N blocks, $(wc -l < "$W/req") requests"
