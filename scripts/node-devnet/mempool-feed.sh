#!/bin/sh
# The full-state validator's mempool feed (node/mempool.tl): polls a tempo
# node's transaction pool over its HTTP RPC (eth_newPendingTransactionFilter,
# then eth_getFilterChanges every POLL seconds) and appends each new pending
# transaction, as eth_getRawTransactionByHash returns its EIP-2718 bytes, to
# OUT as a "T <hex>" line. The validator reads OUT without blocking (the
# node input's "M <OUT>" line, scripts/node-devnet/tl-validator-full.sh
# MEMPOOL=1) and builds its proposals from it. A filter the node dropped
# (a restart) is made again; the feed runs until killed.
# usage: scripts/node-devnet/mempool-feed.sh <rpc url[,rpc url...]> <out>
# env: POLL (seconds between polls, default 0.2)
set -eu
RPCS=$1; OUT=$2; POLL=${POLL:-0.2}
rpc() { curl -sf -m 5 -X POST -H 'content-type: application/json' --data "$2" "$1"; }
F=; U=
while :; do
  if [ -z "$F" ]; then
    for u in $(echo "$RPCS" | tr , ' '); do
      F=$(rpc "$u" '{"jsonrpc":"2.0","id":1,"method":"eth_newPendingTransactionFilter","params":[]}' | jq -r '.result // empty' 2> /dev/null) || F=
      if [ -n "$F" ]; then U=$u; break; fi
    done
    [ -n "$F" ] || { sleep 1; continue; }
  fi
  hs=$(rpc "$U" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getFilterChanges\",\"params\":[\"$F\"]}" | jq -r 'if .result then .result[] else "ERR" end' 2> /dev/null) || hs=ERR
  case $hs in *ERR*) F=; continue;; esac
  if [ -n "$hs" ]; then
    q=$(echo "$hs" | awk 'BEGIN { printf "[" } { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getRawTransactionByHash\",\"params\":[\"%s\"]}", (NR > 1 ? "," : ""), NR, $1 } END { printf "]" }')
    rpc "$U" "$q" | jq -r '.[] | .result // empty | "T " + .' >> "$OUT" 2> /dev/null || :
  fi
  sleep "$POLL"
done
