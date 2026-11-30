#!/bin/bash
# tests/node/pipe_devnet/run.sh RPC_CMP=1: the validator's RPC answers for
# every block with transactions against REF's (the STATE_FILES=full
# validator that replayed its block store, every root checked), whole JSON
# with key order normalized (jq -S): eth_getBlockByNumber with its
# transactions, eth_getBlockReceipts, and for each transaction
# eth_getTransactionByHash and eth_getTransactionReceipt, so every field
# (from, feePayer, status, gas, logs, ...) is the reference's. Every
# transaction's from must also be nonzero.
#   save <port> <prefix> <chain>: the validator's answers for the heights
#        of <chain> (pipe_devnet's chain file: "<n> <hash> <state root>
#        <receipts root> <txs>") with transactions, into <prefix>.rpc{b,r,t,u}.json
#   cmp <port> <prefix>: REF's answers for the same blocks and
#        transactions, compared with the saved ones
# Prints one line; exits 1 on a failed check (cmp: the fields that differ,
# with how many values).
set -eu
MODE=$1; PORT=$2; PFX=$3
call() { curl -sf -m 120 -X POST -H 'content-type: application/json' --data-binary @- "http://127.0.0.1:$PORT"; }
# batch <method> <params, a jq filter over the item> < items (one JSON value
# a line) > results (one a line, in order), 100 a request
batch() {
  local m=$1 f=$2 t p; t=$(mktemp)
  split -l 100 - "$t.part."
  for p in "$t".part.*; do
    [ -e "$p" ] || continue
    jq -s -c --arg m "$m" "to_entries | map({jsonrpc: \"2.0\", id: .key, method: \$m, params: (.value | $f)})" "$p" | call |
      jq -c 'if type == "array" then sort_by(.id)[] | .result else error("not a batch answer") end'
  done
  rm -f "$t" "$t".part.*
}
fetch() { # fetch <out prefix>: the answers for $PFX.rpc.heights and $PFX.rpc.hashes
  batch eth_getBlockByNumber '[., true]' < "$PFX.rpc.heights" | jq -s . > "$1.rpcb.json"
  batch eth_getBlockReceipts '[.]' < "$PFX.rpc.heights" | jq -s . > "$1.rpcr.json"
  batch eth_getTransactionByHash '[.]' < "$PFX.rpc.hashes" | jq -s . > "$1.rpct.json"
  batch eth_getTransactionReceipt '[.]' < "$PFX.rpc.hashes" | jq -s . > "$1.rpcu.json"
}
case $MODE in
save)
  awk '$5 > 0 { printf "\"0x%x\"\n", $1 }' "$4" > "$PFX.rpc.heights"
  [ -s "$PFX.rpc.heights" ] || { echo "no block with transactions in $4"; exit 1; }
  batch eth_getBlockByNumber '[., false]' < "$PFX.rpc.heights" | jq -c '.transactions[]' > "$PFX.rpc.hashes"
  fetch "$PFX"
  nb=$(jq length "$PFX.rpcb.json"); nt=$(jq length "$PFX.rpct.json")
  nn=$(cat "$PFX".rpc[brtu].json | jq -s '[.[][] | select(. == null)] | length')
  [ "$nn" = 0 ] || { echo "$nn of the answers null ($nb blocks, $nt transactions)"; exit 1; }
  nz=$(jq '[.[] | .transactions[] | select(.from == "0x0000000000000000000000000000000000000000")] | length' "$PFX.rpcb.json")
  [ "$nz" = 0 ] || { echo "$nz of the $nt transactions in the blocks with from the zero address"; exit 1; }
  echo "$nb blocks and $nt transactions read (block, receipts, by hash, receipt by hash), every from nonzero"
  ;;
cmp)
  fetch "$PFX.ref"
  fail=0; out=
  for k in b r t u; do
    a=$PFX.rpc$k.json; b=$PFX.ref.rpc$k.json
    jq -S . "$a" > "$a.s"; jq -S . "$b" > "$b.s"
    if ! cmp -s "$a.s" "$b.s"; then
      # the leaves that differ, grouped by field name: "<field> (<count>)"
      jq -c 'tostream | select(length == 2)' "$a" | sort > "$a.leaves"
      jq -c 'tostream | select(length == 2)' "$b" | sort > "$b.leaves"
      d=$(comm -3 "$a.leaves" "$b.leaves" | jq -r '.[0] | map(if type == "number" then "[]" else . end) | join(".")' | sort | uniq -c | sort -rn | head -n 8 | awk '{ printf "%s%s (%d)", s, $2, $1; s = ", " }')
      out="$out rpc$k: $d;"; fail=1
    fi
  done
  if [ $fail = 0 ]; then echo "$(jq length "$PFX.rpcb.json") blocks and $(jq length "$PFX.rpct.json") transactions the same JSON as REF's ($(cat "$PFX".rpc[brtu].json.s | wc -c) bytes)"
  else echo "differ from REF's:$out"; fi
  exit $fail
  ;;
*) echo "usage: rpc_cmp.sh save|cmp <port> <prefix> [chain]" >&2; exit 2 ;;
esac
