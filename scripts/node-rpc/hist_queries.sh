#!/bin/sh
# Calls at older blocks (one JSON-RPC request per line) for a chain's blocks
# FIRST..LAST, asked at its head: per block b with transactions, its first
# and last transaction as a call (from, to, data, value; a 0x76 one as its
# calls) at b - 1 (the state the transaction ran on) and at b, through
# eth_call, eth_estimateGas, eth_createAccessList, trace_call (trace and
# stateDiff), debug_traceCall (callTracer, prestateTracer with diffMode); all
# of b's transactions as one trace_callMany at b - 1; and at b - 1 the
# senders' balance, nonce and TIP-20 balances and the targets' code and
# slot 0, with the block named by number, by hash and as {"blockNumber": ..}.
# Then a few at "earliest" and an unknown hash.
# usage: scripts/node-rpc/hist_queries.sh <rpc url> <first> <last> > requests.jsonl
set -eu
RPC=$1; FIRST=$2; LAST=$3
H=$(mktemp -d); trap 'rm -rf "$H"' EXIT
b=$FIRST
: > "$H/req"
while [ "$b" -le "$LAST" ]; do
  printf '{"jsonrpc":"2.0","id":%d,"method":"eth_getBlockByNumber","params":["0x%x",true]}\n' "$b" "$b" >> "$H/req"
  b=$((b + 1))
done
BATCH=20 sh "$(dirname "$0")/record.sh" "$RPC" "$H/req" > "$H/blocks"
jq -c '.result | select(.transactions | length > 0)' "$H/blocks" > "$H/txb"
jq -c '.result | {key: .number, value: .hash}' "$H/blocks" | jq -sc from_entries > "$H/hashes"
jq -c --slurpfile hs "$H/hashes" '
  def q($m; $p): {jsonrpc: "2.0", method: $m, params: $p};
  def hex($n): "0x" + ([$n | recurse(if . >= 16 then ./16 | floor else empty end)] | map(. % 16) | reverse
    | map("0123456789abcdef"[.:.+1]) | join(""));
  def num($h): $h | ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
  def call($t): if $t.type == "0x76" then {from: $t.from, calls: [$t.calls[] | {to, value, input}]}
    else {from: $t.from, data: $t.input, value: $t.value} + (if $t.to then {to: $t.to} else {} end) end;
  . as $blk | num($blk.number) as $b | hex($b - 1) as $p | $blk.transactions as $txs
  | ([$txs[0], $txs[-1]] | unique_by(.hash)) as $pick
  | ($pick[] | call(.) as $c | ($p, $blk.number) as $at |
      q("eth_call"; [$c, $at]), q("eth_estimateGas"; [$c, $at]), q("eth_createAccessList"; [$c, $at]),
      q("trace_call"; [$c, ["trace", "stateDiff"], $at]),
      q("debug_traceCall"; [$c, $at, {tracer: "callTracer"}]),
      q("debug_traceCall"; [$c, $at, {tracer: "prestateTracer", tracerConfig: {diffMode: true}}])),
    q("trace_callMany"; [[$txs[] | [call(.), ["trace", "stateDiff"]]], $p]),
    ([$txs[].from] | unique | .[] as $f |
      q("eth_getBalance"; [$f, $p]), q("eth_getTransactionCount"; [$f, {blockHash: $hs[0][$p]}]),
      (["0x20c0000000000000000000000000000000000000", "0x20c0000000000000000000000000000000000001"] | .[] |
        q("eth_call"; [{to: ., data: ("0x70a08231000000000000000000000000" + ($f | ltrimstr("0x")))}, {blockNumber: $p}]))),
    ([$txs[] | (.to // empty), (.calls // [] | .[].to // empty)] | unique | .[] |
      q("eth_getCode"; [., $p]), q("eth_getStorageAt"; [., "0x0", $p]))
' "$H/txb" > "$H/out"
jq -nc --slurpfile hs "$H/hashes" --arg mid "$(printf '0x%x' $(((FIRST + LAST) / 2)))" --arg fut "$(printf '0x%x' $((LAST + 1000)))" '
  def q($m; $p): {jsonrpc: "2.0", method: $m, params: $p};
  {to: "0x20c0000000000000000000000000000000000000", data: "0x18160ddd"} as $c
  | "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266" as $a
  | "0x1111111111111111111111111111111111111111111111111111111111111111" as $unk
  | ($hs[0][$mid], {blockHash: $hs[0][$mid]}, $unk, {blockHash: $unk}, $fut) as $at
  | q("eth_call"; [$c, $at]), q("eth_estimateGas"; [$c, $at]), q("eth_createAccessList"; [$c, $at]),
    q("trace_call"; [$c, ["trace"], $at]), q("debug_traceCall"; [$c, $at, {tracer: "callTracer"}]),
    q("trace_callMany"; [[[$c, ["trace"]]], $at]),
    q("eth_getCode"; [$c.to, $at]), q("eth_getStorageAt"; [$c.to, "0x0", $at]), q("eth_getTransactionCount"; [$a, $at])' >> "$H/out"
jq -nc 'def q($m; $p): {jsonrpc: "2.0", method: $m, params: $p};
  q("eth_call"; [{to: "0x20c0000000000000000000000000000000000000", data: "0x18160ddd"}, "earliest"]),
  q("eth_getBalance"; ["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266", "earliest"]),
  q("trace_call"; [{to: "0x20c0000000000000000000000000000000000000", data: "0x18160ddd"}, ["trace"], "0x0"]),
  q("debug_traceCall"; [{to: "0x20c0000000000000000000000000000000000000", data: "0x18160ddd"}, "earliest", {tracer: "callTracer"}]),
  q("eth_call"; [{to: "0x20c0000000000000000000000000000000000000", data: "0x18160ddd"},
    {blockHash: "0x1111111111111111111111111111111111111111111111111111111111111111"}])' >> "$H/out"
awk '{ sub(/^\{/, "{\"id\":" (700000 + NR) ","); print }' "$H/out"
