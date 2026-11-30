#!/bin/sh
# Rebuilds tests/node/rpc_ws's fixture from a fresh one-node Rust dev chain
# that mines a block per pending transaction (scripts/node-rpc/devnet.sh
# start with BLOCK_TIME=0, its WebSocket at WS_PORT): drivers/ws_client.tl
# connects, runs client.txt's subscriptions (@7@ is the id request 7 got),
# scenario.sh sends the transactions, and everything the client receives
# is kept (expected.txt.gz: "M <frame>" lines); the follower input is
# written as tests/node/rpc_filter/regen.sh does (the raw transactions as J
# lines after the head that took them). Needs cast, jq and curl.
# usage: tests/node/rpc_ws/regen.sh <rpc url> <ws port> <genesis.json>   (repository root)
set -eu
RPC=$1; WSP=$2; G=$3
D=tests/node/rpc_ws
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
[ "$(cast block-number --rpc-url "$RPC")" = 0 ] || { echo "regen: needs a fresh chain" >&2; exit 1; }
S=src-tl
tests/crypto/tlc.sh build0 $S/rt.tl $S/crypto/sha1.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/hex.tl $S/node/ws.tl $S/drivers/ws_client.tl -o "$W/wsc" > /dev/null
: > "$W/req"; : > "$W/resp"; : > "$W/ids"
mkfifo "$W/cin"
"$W/wsc" "$WSP" < "$W/cin" > "$W/ws.txt" &
exec 3> "$W/cin"
# the subscriptions, then the id of request 7 for the unsubscribes
sed -n '1,/^W 7 /p' "$D/client.txt" >&3
n=0; while [ "$(grep -c '"id":' "$W/ws.txt" || true)" -lt 7 ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
S7=$(grep '"id":7,' "$W/ws.txt" | sed 's/^M //' | jq -r .result)
sed -n '/^W 7 /,$p' "$D/client.txt" | tail -n +2 | sed "s/@7@/$S7/g" >&3
RPC=$RPC W=$W sh "$D/scenario.sh"
sleep 2
echo "W 100000 3000" >&3
echo Q >&3
exec 3>&-
wait
gzip -9n < "$W/ws.txt" > "$D/expected.txt.gz"
N=$(cast block-number --rpc-url "$RPC")
EP=$(jq -r .config.epochLength "$G")
{ sh src-tl/node/genesis.sh "$G" "$RPC" | grep -v '^G '
  echo "E $EP"
  FIN=0 PRE=0 EPOCH=$EP sh scripts/node-follow/fetch-live.sh "$RPC" 1 "$N"; } > "$W/s.txt"
awk -v Q="$W/req" '
  BEGIN { while ((getline l < Q) > 0) { h = l; sub(/ .*/, "", h); sub(/^[0-9]+ /, "", l); q[h] = q[h] "J " l "\n" } }
  { print }
  $1 == "B" { b = $2 }
  $1 == "R" && (b in q) { printf "%s", q[b]; delete q[b] }' "$W/s.txt" | gzip -9n > "$D/input.txt.gz"
echo "regen: $N blocks, $(wc -l < "$W/req") transactions, $(wc -l < "$W/ws.txt") frames"
