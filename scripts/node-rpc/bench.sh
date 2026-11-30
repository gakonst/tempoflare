#!/bin/sh
# RPC latency under concurrent load, the tl follower against a tempo node on
# the same machine (both following the same chain): builds a request mix
# from the newest W blocks both nodes hold, then drives each node with
# drivers/rpc_bench.tl (C connections kept busy, N requests) and prints per
# method p50 / p99 / max in microseconds for both, mixed (every method in
# one shuffled stream) and alone (each method's requests by themselves).
# The mix, per tag:
#   blockNumber        eth_blockNumber
#   getBlockFull       eth_getBlockByNumber(n, true), every block of the window
#   receipt            eth_getTransactionReceipt, every tx
#   getLogs10/100/1000 eth_getLogs over 10, 100 and 1000 blocks ending in the window
#   getLogsAddr1000    the same 1000 blocks filtered by the newest 100 blocks'
#                      most frequent log address
#   ethCall            eth_call of each tx's first call at latest ({from, to,
#                      input} of a 0x76 tx's calls[0], else of the tx itself;
#                      0x76 txs have no top-level to or input)
#   ethCallBal         eth_call of balanceOf(from) on each tx's fee token
#   traceTx            debug_traceTransaction with callTracer
#   getProof           eth_getProof of each tx's call target (slot 0) at latest
#   sendRaw            eth_sendRawTransaction of each tx's own bytes (already
#                      included: both answer an error after decoding,
#                      recovering and checking it; its err column counts
#                      those rejections, and a dump-mode pass checks both
#                      nodes reject the first 50 with the same code)
# Then newHeads delivery over WebSocket: rpc_bench ws subscribes on both
# nodes at once for WSS seconds (ws.tl / ws.tempo: "N <block> <recv unix
# ms> <block time ms>") and, over the blocks both delivered, prints per node
# p50 / p99 / max of recv - block time (timestampMillis) in milliseconds,
# then the per-block tl recv - tempo recv p50 / p99 with the p50's winner
# (negative: tl first). The follower serves WebSocket on its HTTP port;
# tempo on its --ws.port (scripts/node-replay/box-setup.sh starts it with
# --ws on 8547).
# usage: scripts/node-rpc/bench.sh <rpc_bench binary> <tl port> <tempo port> <out dir>
# env: W (window, default 200 blocks), C (connections, default 32),
#      N (requests per run, default 20000), ALONE (1, the default: also each
#      method alone with N/4 requests), SEED (shuffle, default 1),
#      WSS (WebSocket seconds, default 60; 0 skips it), TLWS (the follower's
#      WebSocket port, default the tl port), TWS (tempo's, default 8547)
set -eu
RB=$1; TLP=$2; TP=$3; OUT=$4
W=${W:-200}; C=${C:-32}; N=${N:-20000}; ALONE=${ALONE:-1}; SEED=${SEED:-1}
WSS=${WSS:-60}; TLWS=${TLWS:-$TLP}; TWS=${TWS:-8547}
mkdir -p "$OUT"
rpc() { curl -sf -H 'content-type: application/json' --data "$2" "http://127.0.0.1:$1"; }
bn() { rpc "$1" '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r .result; }
x() { printf 0x%x "$1"; }
h1=$(( $(bn "$TLP") )); h2=$(( $(bn "$TP") ))
H=$h1; [ "$h2" -lt "$H" ] && H=$h2
F=$(( H - W + 1 ))
echo "bench: blocks $F..$H (tl head $h1, tempo head $h2), C=$C N=$N" >&2
: > "$OUT/blocks.jsonl"
b=$F
while [ "$b" -le "$H" ]; do
  rpc "$TP" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$(x "$b")\",true]}" | jq -c .result >> "$OUT/blocks.jsonl"
  b=$((b + 1))
done
jq -r '.transactions[].hash' "$OUT/blocks.jsonl" | head -400 | while read -r t; do
  rpc "$TP" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"debug_getRawTransaction\",\"params\":[\"$t\"]}" | jq -r .result
done > "$OUT/raw.txt"
LA=$(rpc "$TP" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{\"fromBlock\":\"$(x $((H - 99)))\",\"toBlock\":\"$(x "$H")\"}]}" \
  | jq -r '[.result[].address] | group_by(.) | max_by(length) | .[0] // empty')
[ -n "$LA" ] || LA=0x20c0000000000000000000000000000000000000
{
  i=0; while [ $i -lt 50 ]; do echo 'blockNumber {"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'; i=$((i + 1)); done
  jq -c '{jsonrpc: "2.0", id: 1, method: "eth_getBlockByNumber", params: [.number, true]}' "$OUT/blocks.jsonl" | sed 's/^/getBlockFull /'
  jq -c '.transactions[] | {jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [.hash]}' "$OUT/blocks.jsonl" | head -400 | sed 's/^/receipt /'
  jq -c '.transactions[] | (.calls[0] // {to: .to, input: .input}) as $c | select($c.to != null)
    | {jsonrpc: "2.0", id: 1, method: "eth_call", params: [{from: .from, to: $c.to, input: ($c.input // $c.data // "0x")}, "latest"]}' "$OUT/blocks.jsonl" | head -400 | sed 's/^/ethCall /'
  jq -c '.transactions[] | select(.feeToken != null) | {jsonrpc: "2.0", id: 1, method: "eth_call", params: [{to: .feeToken, input: ("0x70a08231000000000000000000000000" + (.from | ltrimstr("0x")))}, "latest"]}' "$OUT/blocks.jsonl" | head -400 | sed 's/^/ethCallBal /'
  jq -c '.transactions[] | {jsonrpc: "2.0", id: 1, method: "debug_traceTransaction", params: [.hash, {tracer: "callTracer"}]}' "$OUT/blocks.jsonl" | head -400 | sed 's/^/traceTx /'
  jq -c '.transactions[] | (.calls[0].to // .to) as $t | select($t != null) | {jsonrpc: "2.0", id: 1, method: "eth_getProof", params: [$t, ["0x0"], "latest"]}' "$OUT/blocks.jsonl" | head -400 | sed 's/^/getProof /'
  jq -R -c 'select(startswith("0x")) | {jsonrpc: "2.0", id: 1, method: "eth_sendRawTransaction", params: [.]}' "$OUT/raw.txt" | sed 's/^/sendRaw /'
  for span in 10 100 1000; do
    k=0; while [ $k -lt 40 ]; do
      e=$(( H - (k * 7919) % W )); s=$(( e - span + 1 ))
      echo "getLogs$span {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{\"fromBlock\":\"$(x $s)\",\"toBlock\":\"$(x $e)\"}]}"
      [ $span = 1000 ] && echo "getLogsAddr1000 {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getLogs\",\"params\":[{\"fromBlock\":\"$(x $s)\",\"toBlock\":\"$(x $e)\",\"address\":\"$LA\"}]}"
      k=$((k + 1))
    done
  done
} > "$OUT/all.txt"
awk -v s="$SEED" 'BEGIN { srand(s) } { print rand() "\t" $0 }' "$OUT/all.txt" | sort -k1,1 | cut -f2- > "$OUT/mixed.txt"
echo "bench: $(wc -l < "$OUT/mixed.txt") requests:$(cut -d' ' -f1 "$OUT/all.txt" | sort | uniq -c | awk '{printf " %s=%s", $2, $1}')" >&2
run() { # <label> <file> <n>
  "$RB" "$TLP" "$C" "$3" < "$2" > "$OUT/$1.tl"
  "$RB" "$TP" "$C" "$3" < "$2" > "$OUT/$1.tempo"
  awk -v lab="$1" 'FNR == NR { if ($1 == "L") a[$2] = $0; if ($1 == "T") rt = $4; next }
    $1 == "L" && ($2 in a) { split(a[$2], t, " "); printf "%s %-16s n=%-6s err=%s/%s p50 %8s %8s  p99 %9s %9s  max %9s %9s  x%.2f %s\n",
      lab, $2, $3, t[4], $4, t[5], $5, t[7], $7, t[8], $8, ($7 + 0) / (t[7] + (t[7] == 0)), (2 * t[7] <= $7 + 0) ? "2x" : (t[7] + 0 < $7 + 0) ? "tl" : "tempo" }
    $1 == "T" { r = $4 }
    END { printf "%s req/s tl %s tempo %s\n", lab, rt, r }' "$OUT/$1.tl" "$OUT/$1.tempo"
}
# sendRaw resubmits included txs, so both nodes must reject every one
# (its err column counts those rejections, not failures): check they reject
# with the same JSON-RPC error code, one request at a time in dump mode.
grep '^sendRaw ' "$OUT/all.txt" | head -50 > "$OUT/sendraw.txt"
if [ -s "$OUT/sendraw.txt" ]; then
  "$RB" "$TLP" 1 "$(wc -l < "$OUT/sendraw.txt")" 0 1 < "$OUT/sendraw.txt" | jq -c '.error.code // "accepted"' > "$OUT/sendraw.tl" || :
  "$RB" "$TP" 1 "$(wc -l < "$OUT/sendraw.txt")" 0 1 < "$OUT/sendraw.txt" | jq -c '.error.code // "accepted"' > "$OUT/sendraw.tempo" || :
  paste -d ' ' "$OUT/sendraw.tl" "$OUT/sendraw.tempo" | awk '{ n++; if ($1 == $2) k++; if ($1 == "\"accepted\"" || $2 == "\"accepted\"") a++ }
    END { printf "# sendRaw (included txs, rejected by design): same error code %d/%d, accepted %d\n", k, n, a }'
fi
echo "# run tag n err(tl/tempo) p50(tl tempo) p99(tl tempo) max(tl tempo) tempo-p99/tl-p99 verdict (2x: tl p99 at most half of tempo's; else the faster), microseconds"
run mixed "$OUT/mixed.txt" "$N"
if [ "$ALONE" = 1 ]; then
  for t in $(cut -d' ' -f1 "$OUT/all.txt" | sort -u); do
    grep "^$t " "$OUT/mixed.txt" > "$OUT/alone-$t.txt"
    run "alone-$t" "$OUT/alone-$t.txt" $(( N / 4 ))
  done
fi
if [ "$WSS" != 0 ]; then
  echo "bench: newHeads over WebSocket for ${WSS}s (tl :$TLWS, tempo :$TWS)" >&2
  "$RB" ws "$TLWS" "$WSS" > "$OUT/ws.tl" & p1=$!
  "$RB" ws "$TWS" "$WSS" > "$OUT/ws.tempo" & p2=$!
  wait $p1 || echo "bench: rpc_bench ws on :$TLWS failed" >&2
  wait $p2 || echo "bench: rpc_bench ws on :$TWS failed" >&2
  echo "# ws newHeads node n p50 p99 max of recv - block time; tl-tempo: per-block recv difference; milliseconds"
  awk 'function srt(x, n,  i, j, v) { for (i = 2; i <= n; i++) { v = x[i]; for (j = i - 1; j >= 1 && x[j] > v; j--) x[j + 1] = x[j]; x[j + 1] = v } }
    function q(x, n, p) { return x[int((n - 1) * p / 100) + 1] }
    FNR == NR { if ($1 == "N" && $4 > 0 && !($2 in a)) { a[$2] = $3; at[$2] = $4 }; next }
    $1 == "N" && $4 > 0 && ($2 in a) && !($2 in b) { b[$2] = 1; n++; l1[n] = a[$2] - at[$2]; l2[n] = $3 - $4; d[n] = a[$2] - $3 }
    END { if (n == 0) { print "ws newHeads: no block both nodes delivered"; exit }
      srt(l1, n); srt(l2, n); srt(d, n)
      printf "ws newHeads %-5s n=%-5d p50 %6d  p99 %6d  max %6d\n", "tl", n, q(l1, n, 50), q(l1, n, 99), l1[n]
      printf "ws newHeads %-5s n=%-5d p50 %6d  p99 %6d  max %6d\n", "tempo", n, q(l2, n, 50), q(l2, n, 99), l2[n]
      w = q(d, n, 50); printf "ws newHeads tl-tempo recv p50 %6d  p99 %6d %s\n", w, q(d, n, 99), (w < 0) ? "tl" : (w > 0) ? "tempo" : "tie" }' \
    "$OUT/ws.tl" "$OUT/ws.tempo"
fi
