#!/bin/sh
# JSON-RPC requests for checking the tl follower's RPC against a Rust node,
# one per line, for blocks FIRST..LAST of the chain behind RPC (which must
# still serve them): per block eth_getBlockByNumber (hashes and full txs),
# eth_getBlockByHash, the tx and uncle counts, eth_getBlockReceipts and the
# raw block and header; per tx eth_getTransactionByHash, both by-index
# forms, eth_getTransactionReceipt and debug_getRawTransaction; eth_getLogs
# over the range, per block hash, per emitting address and per first topic
# (and both, and a null-topic wildcard); state at LAST (eth_getBalance,
# eth_getCode, eth_getTransactionCount for every sender, recipient, log
# address and created contract, eth_getStorageAt for every slot the blocks'
# prestate traces show); chain id, blocks past LAST and unknown hashes
# (null) and malformed params (errors).
# usage: scripts/node-rpc/queries.sh <rpc url> <first> <last> > requests.jsonl
# env: STATE (all: the state queries cover every block's accounts and slots;
#      last: only the last block's, for a follower that keeps only the last
#      block's prestate; none), SLOTS (max eth_getStorageAt requests, 400),
#      CONSENSUS (1: also consensus_getFinalization for every block),
#      MORE (1, the default: also per block eth_getHeaderBy{Number,Hash},
#      eth_getUncleBy*AndIndex, debug_getRawReceipts and eth_feeHistory up to
#      4 blocks back, then eth_feeHistory over the window with percentile
#      sets, null, none, [], count 0 and bad percentiles, web3_sha3,
#      net_version and eth_syncing), QUERIES_ONLY (more: only those, the requests a
#      fixture recorded before them lacks; trace: only the TRACE requests),
#      TRACE (1: also per block debug_traceBlockByNumber with callTracer and
#      prestateTracer diffMode, debug_traceBlockByHash with 4byteTracer and
#      noopTracer, per tx debug_traceTransaction with callTracer withLog and
#      onlyTopCall, prestateTracer for the block's first two txs and without
#      code and storage for its first, the default struct logger for the
#      first tx of the first four blocks with txs (and with memory and
#      return data but no stack, and without storage, for the first),
#      trace_block and trace_replayBlockTransactions (trace, stateDiff) per
#      block, trace_transaction and trace_get ([0], []) per tx,
#      trace_replayTransaction (trace for the first two txs, stateDiff and
#      vmTrace for the first), trace_filter by the first tx's from and to and with after
#      and count, and unknown tx / block errors)
set -eu
RPC=$1; FIRST=$2; LAST=$3
STATE=${STATE:-all}; SLOTS=${SLOTS:-400}; CONSENSUS=${CONSENSUS:-0}; MORE=${MORE:-1}; ONLY=${QUERIES_ONLY:-0}; TRACE=${TRACE:-0}
[ "$ONLY" = more ] && { ONLY=1; MORE=1; STATE=none; }
[ "$ONLY" = trace ] && { ONLY=1; MORE=0; TRACE=1; STATE=none; }
H=$(mktemp -d); trap 'rm -rf "$H"' EXIT
post() { # body-file -> response on stdout, retried
  n=0
  until curl -sf -m 120 -X POST -H 'content-type: application/json' --data @"$1" "$RPC" > "$H/resp" && jq -e 'type == "array"' "$H/resp" > /dev/null; do
    n=$((n+1)); [ "$n" -lt 30 ] || { echo "queries: rpc failed" >&2; exit 1; }; sleep 2
  done
  cat "$H/resp"
}
# blocks (full txs) and receipts, 20 blocks per request
: > "$H/blocks"; : > "$H/rcpts"; : > "$H/traces"
b=$FIRST
while [ "$b" -le "$LAST" ]; do
  e=$((b + 19)); [ "$e" -le "$LAST" ] || e=$LAST
  req="["; sep=""; k=$b
  while [ "$k" -le "$e" ]; do
    x=$(printf '0x%x' "$k")
    req="$req$sep{\"jsonrpc\":\"2.0\",\"id\":$k,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$x\",true]}"
    sep=","; k=$((k + 1))
  done
  echo "$req]" > "$H/req"; post "$H/req" | jq -c 'sort_by(.id) | .[].result' >> "$H/blocks"
  req="["; sep=""; k=$b
  while [ "$k" -le "$e" ]; do
    x=$(printf '0x%x' "$k")
    req="$req$sep{\"jsonrpc\":\"2.0\",\"id\":$k,\"method\":\"eth_getBlockReceipts\",\"params\":[\"$x\"]}"
    sep=","; k=$((k + 1))
  done
  echo "$req]" > "$H/req"; post "$H/req" | jq -c 'sort_by(.id) | .[].result' >> "$H/rcpts"
  if [ "$STATE" = all ] || { [ "$STATE" = last ] && [ "$e" = "$LAST" ]; }; then
    req="["; sep=""; k=$b; [ "$STATE" = all ] || k=$LAST
    while [ "$k" -le "$e" ]; do
      x=$(printf '0x%x' "$k")
      req="$req$sep{\"jsonrpc\":\"2.0\",\"id\":$k,\"method\":\"debug_traceBlockByNumber\",\"params\":[\"$x\",{\"tracer\":\"prestateTracer\"}]}"
      sep=","; k=$((k + 1))
    done
    echo "$req]" > "$H/req"; post "$H/req" | jq -c '.[].result // [] | .[] | .result // {}' >> "$H/traces"
  fi
  b=$((e + 1))
done
LASTX=$(printf '0x%x' "$LAST")
jq -nc --slurpfile B "$H/blocks" --slurpfile R "$H/rcpts" --slurpfile T "$H/traces" \
   --arg last "$LASTX" --arg state "$STATE" --argjson slots "$SLOTS" --arg cons "$CONSENSUS" \
   --arg more "$MORE" --arg only "$ONLY" --arg trace "$TRACE" '
  def q($m; $p): {jsonrpc: "2.0", method: $m, params: $p};
  def hexn: ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
  ($B | map(select(. != null))) as $bs
  | ($R | map(select(. != null)) | add // []) as $rs
  | ($bs | first.number | hexn) as $fn
  | ($last | hexn) as $ln
  | def hx: "0x" + ([recurse(if . >= 16 then (. / 16 | floor) else empty end)] | map(. % 16) | reverse | map("0123456789abcdef"[.:.+1]) | add);
    (if $only == "1" then [] else [ q("eth_chainId"; []),
      ($bs[] | . as $b
        | q("eth_getBlockByNumber"; [$b.number, false]),
          q("eth_getBlockByNumber"; [$b.number, true]),
          q("eth_getBlockByHash"; [$b.hash, false]),
          q("eth_getBlockByHash"; [$b.hash, true]),
          q("eth_getBlockTransactionCountByNumber"; [$b.number]),
          q("eth_getBlockTransactionCountByHash"; [$b.hash]),
          q("eth_getUncleCountByBlockNumber"; [$b.number]),
          q("eth_getUncleCountByBlockHash"; [$b.hash]),
          q("eth_getBlockReceipts"; [$b.number]),
          q("debug_getRawBlock"; [$b.number]),
          q("debug_getRawHeader"; [$b.number]),
          ($b.transactions[] | . as $t
            | q("eth_getTransactionByHash"; [$t.hash]),
              q("eth_getTransactionByBlockNumberAndIndex"; [$t.blockNumber, $t.transactionIndex]),
              q("eth_getTransactionByBlockHashAndIndex"; [$t.blockHash, $t.transactionIndex]),
              q("eth_getTransactionReceipt"; [$t.hash]),
              q("debug_getRawTransaction"; [$t.hash])),
          q("eth_getTransactionByBlockNumberAndIndex"; [$b.number, "0x\($b.transactions | length | tostring)"]),
          q("eth_getLogs"; [{blockHash: $b.hash}]),
          (if $cons == "1" then q("consensus_getFinalization"; [{height: ($b.number | hexn)}]) else empty end)),
      ($bs | first.number) as $f
      | q("eth_getLogs"; [{fromBlock: $f, toBlock: $last}]),
      ([$rs[].logs[].address] | unique | .[:24][] | q("eth_getLogs"; [{fromBlock: $f, toBlock: $last, address: .}])),
      ([$rs[].logs[] | .topics[0] // empty] | unique | .[:24][] | q("eth_getLogs"; [{fromBlock: $f, toBlock: $last, topics: [.]}])),
      ([$rs[].logs[] | select((.topics | length) > 1) | {a: .address, t0: .topics[0], t1: .topics[1]}] | unique | .[:24][]
        | q("eth_getLogs"; [{fromBlock: $f, toBlock: $last, address: [.a], topics: [[.t0], .t1]}]),
          q("eth_getLogs"; [{fromBlock: $f, toBlock: $last, topics: [null, .t1]}])),
      (if $state == "none" then empty else
        ((if $state == "all" then [$rs[] | .from, .to, .contractAddress, (.logs[].address)] else [] end) + [$T[] | keys[]]
          | map(select(. != null) | ascii_downcase) | unique | .[:200][]
          | q("eth_getBalance"; [., $last]), q("eth_getCode"; [., $last]), q("eth_getTransactionCount"; [., $last])),
        ([$T[] | to_entries[] | .key as $a | (.value.storage // {}) | keys[] | [($a | ascii_downcase), .]] | unique | .[:$slots][]
          | q("eth_getStorageAt"; [.[0], .[1], $last]))
      end),
      q("eth_getBlockByNumber"; ["0x\((($last | ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end))) + 1000) | tostring)", false]),
      q("eth_getBlockByHash"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef", false]),
      q("eth_getTransactionByHash"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef"]),
      q("eth_getTransactionReceipt"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef"]),
      q("eth_getBlockByNumber"; ["0xzz", false]),
      q("eth_getTransactionByHash"; ["0x12"]),
      q("eth_getBalance"; ["0x12", $last])
    ] end)
    + (if $more == "1" then [
      ($bs[] | . as $b
        | q("eth_getHeaderByNumber"; [$b.number]),
          q("eth_getHeaderByHash"; [$b.hash]),
          q("eth_getUncleByBlockNumberAndIndex"; [$b.number, "0x0"]),
          q("eth_getUncleByBlockHashAndIndex"; [$b.hash, "0x0"]),
          q("debug_getRawReceipts"; [$b.number]),
          q("debug_getRawReceipts"; [$b.hash]),
          (($b.number | hexn) as $n | [4, $n - $fn + 1] | min | q("eth_feeHistory"; [hx, $b.number, [25, 50, 75]]))),
      ($ln - $fn + 1) as $w | (($fn + $ln) / 2 | floor | hx) as $mid
      | q("eth_feeHistory"; [($w | hx), $last, [0, 10, 25, 50, 75, 90, 100]]),
        q("eth_feeHistory"; [$w, $last, null]),
        q("eth_feeHistory"; [($w | hx), $last]),
        q("eth_feeHistory"; [($w | hx), $last, []]),
        q("eth_feeHistory"; ["0x1", ($fn | hx), [50]]),
        q("eth_feeHistory"; ["0x0", $last, [50]]),
        q("eth_feeHistory"; ["0x2", $mid, [12.5, 33.3, 99.9]]),
        q("eth_feeHistory"; ["0x2", $mid, [50, 10]]),
        q("eth_feeHistory"; ["0x2", $mid, [101]]),
        q("eth_feeHistory"; ["0x2", $mid, [-1]]),
        q("eth_feeHistory"; ["0x2", "0xzz", []]),
        q("eth_getHeaderByHash"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef"]),
        q("eth_getUncleByBlockHashAndIndex"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef", "0x0"]),
        q("debug_getRawReceipts"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef"]),
        q("web3_sha3"; ["0x"]),
        q("web3_sha3"; ["0x68656c6c6f"]),
        q("web3_sha3"; ["0xzz"]),
        q("net_version"; []),
        q("eth_syncing"; [])
    ] else [] end)
    + (if $trace == "1" then ($bs | first.number) as $f0 | [
      ($bs[] | . as $b
        | q("debug_traceBlockByNumber"; [$b.number, {tracer: "callTracer"}]),
          q("debug_traceBlockByNumber"; [$b.number, {tracer: "prestateTracer", tracerConfig: {diffMode: true}}]),
          q("debug_traceBlockByHash"; [$b.hash, {tracer: "4byteTracer"}]),
          q("debug_traceBlockByHash"; [$b.hash, {tracer: "noopTracer"}]),
          ($b.transactions[] | . as $t
            | q("debug_traceTransaction"; [$t.hash, {tracer: "callTracer", tracerConfig: {withLog: true}}]),
              q("debug_traceTransaction"; [$t.hash, {tracer: "callTracer", tracerConfig: {onlyTopCall: true}}])),
          ($b.transactions[:2][] | q("debug_traceTransaction"; [.hash, {tracer: "prestateTracer"}])),
          ($b.transactions[:1][] | q("debug_traceTransaction"; [.hash, {tracer: "prestateTracer", tracerConfig: {disableCode: true, disableStorage: true}}]))),
      ([$bs[] | .transactions[0] // empty] | .[:4][] | q("debug_traceTransaction"; [.hash, {}])),
      ([$bs[] | .transactions[0] // empty] | .[:1][] | q("debug_traceTransaction"; [.hash, {enableMemory: true, enableReturnData: true, disableStack: true}]),
        q("debug_traceTransaction"; [.hash, {disableStorage: true}])),
      ($bs[] | . as $b
        | q("trace_block"; [$b.number]),
          q("trace_replayBlockTransactions"; [$b.number, ["trace", "stateDiff"]]),
          ($b.transactions[] | . as $t
            | q("trace_transaction"; [$t.hash]),
              q("trace_get"; [$t.hash, ["0x0"]]),
              q("trace_get"; [$t.hash, []])),
          ($b.transactions[:2][] | q("trace_replayTransaction"; [.hash, ["trace"]])),
          ($b.transactions[:1][] | q("trace_replayTransaction"; [.hash, ["stateDiff"]]),
            q("trace_replayTransaction"; [.hash, ["vmTrace"]]))),
      ([$fn, $ln - 49] | max | hx) as $f50
      | ([$bs[] | .transactions[0] // empty] | .[-1:][]
        | q("trace_filter"; [{fromBlock: $f50, toBlock: $last, fromAddress: [.from]}]),
          (if .to then q("trace_filter"; [{fromBlock: $f50, toBlock: $last, toAddress: [.to]}]) else empty end)),
      q("trace_filter"; [{fromBlock: $f50, toBlock: $last, after: 1, count: 3}]),
      q("trace_filter"; [{fromBlock: ($ln - 200 | hx), toBlock: $last}]),
      q("trace_transaction"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef"]),
      q("trace_replayTransaction"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef", ["trace"]]),
      q("trace_block"; [($ln + 1000000000 | hx)]),
      q("debug_traceTransaction"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef", {tracer: "callTracer"}]),
      q("debug_traceBlockByHash"; ["0x00000000000000000000000000000000000000000000000000000000deadbeef", {tracer: "callTracer"}]),
      q("debug_traceBlockByNumber"; [($ln + 1000000000 | hx), {tracer: "callTracer"}])
    ] else [] end)
  | to_entries[] | .value + {id: (.key + 1)}'
