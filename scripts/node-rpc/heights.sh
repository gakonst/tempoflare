#!/bin/sh
# Records a Rust node's head-relative answers at every height of a recorded
# dev chain: for each height H in FIRST..LAST, the blocks 1..H of a
# tests/node/rpc fixture's stream are imported into a fresh tempo datadir
# (scripts/node-rpc/devnet.sh import), the node is started with a long
# BLOCK_TIME (so it mines nothing), asked the requests heads.sh writes for
# H, and stopped. Appends "<H> <request>" lines to <out>/requests.txt and
# the answers, one per line in the same order, to <out>/rust.jsonl.
# usage: scripts/node-rpc/heights.sh <stream.txt.gz> <first> <last> <out dir>
# env: TEMPO (the reference binary), PORT (default 18740), STEP (heights
#      between recorded ones, default 1)
set -eu
S=$1; FIRST=$2; LAST=$3; O=$4; STEP=${STEP:-1}
R=$(cd "$(dirname "$0")/../.." && pwd)
PORT=${PORT:-18740}; export PORT
mkdir -p "$O"; O=$(cd "$O" && pwd)
H=$FIRST
while [ "$H" -le "$LAST" ]; do
  W=$O/h$H; rm -rf "$W"; mkdir -p "$W"
  # the stream up to block H's R line
  gzip -dc "$S" | awk -v h="$H" '{ print } $1 == "B" { n = $2 } $1 == "R" && n == h { exit }' | gzip > "$W/s.gz"
  sh "$R/scripts/node-rpc/devnet.sh" import "$W" "$W/s.gz" > /dev/null
  BLOCK_TIME=100000s sh "$R/scripts/node-rpc/devnet.sh" start "$W" > /dev/null
  sh "$R/scripts/node-rpc/heads.sh" "$H" > "$W/q"
  sh "$R/scripts/node-rpc/record.sh" "http://127.0.0.1:$PORT" "$W/q" > "$W/a"
  head=$(curl -sf -m 10 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "http://127.0.0.1:$PORT" | jq -r .result)
  sh "$R/scripts/node-rpc/devnet.sh" stop "$W" > /dev/null
  [ "$(printf '%d' "$head")" = "$H" ] || { echo "heights: node head $head at height $H" >&2; exit 1; }
  [ "$(wc -l < "$W/a")" = "$(wc -l < "$W/q")" ] || { echo "heights: answers missing at height $H" >&2; exit 1; }
  sed "s/^/$H /" "$W/q" >> "$O/requests.txt"
  cat "$W/a" >> "$O/rust.jsonl"
  rm -rf "$W"
  H=$((H + STEP))
done
