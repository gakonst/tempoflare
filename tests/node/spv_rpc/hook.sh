#!/bin/bash
# tests/node/spv_rpc/run.sh's calls (tests/node/pipe_devnet/run.sh
# LONE_HOOK) to the lone full validator's RPC on port $1, its process
# group's leader $5: a proof and three calls at an older block (what a
# client sends to see why a transaction failed: its state at the parent
# block), each answered within 5 s (a result, or "historical state
# unavailable" where the mempool process cannot take r3's roots), then
# eth_blockNumber answered within a second five times while the head
# moves. Then the mempool process killed: the node must stop within 5 s
# with its "mempool process exited" line, not finalize on without an RPC.
# First the block ring: its startup line names the file it maps, which
# exists, and block 2 is read back from it.
# Prints "spv_rpc: ok ..." per check, "spv_rpc: FAIL ..." on a failure.
# usage: hook.sh <rpc port> <prefix> <node_keys> <node_load> <validator pid>
set -u
PORT=$1; PFX=$2; KEYS=$3; VPID=$5
U=http://127.0.0.1:$PORT
fail=0
ok() { echo "spv_rpc: ok $*"; }
bad() { echo "spv_rpc: FAIL $*"; fail=1; }
# rpc <method> <params json> <seconds>: the answer's body, empty when none came in time
rpc() { curl -s -m "$3" -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$U" 2> /dev/null || :; }
head_n() { rpc eth_blockNumber '[]' "${1:-1}" | jq -r '.result // empty' 2> /dev/null; }
A=0x$("$KEYS" 0 1 | awk '{ print $3 }')
P0=0x20c0000000000000000000000000000000000000
end=$(( $(date +%s) + 30 ))
while :; do h=$(head_n 2); [ -n "$h" ] && [ $((h)) -ge 3 ] && break; [ "$(date +%s)" -lt $end ] || { bad "the head did not reach 3"; exit 1; }; sleep 0.5; done
# the RPC's block ring is the file beside the journal (node/rpc.tl
# rs_fmap: "node: rpc_ring <bytes> file <path>"), and serves what it holds
rl=$(grep -h '^node: rpc_ring ' "$PFX.out" 2> /dev/null | head -n 1)
rf=${rl##* file }
b2=$(rpc eth_getBlockByNumber '["0x2",false]' 5 | jq -r '.result.hash // empty' 2> /dev/null)
if [ -n "$rl" ] && [ "$rf" != "$rl" ] && [ -f "$rf" ] && [ -n "$b2" ]; then ok "the block ring maps $(basename "$rf") ($(echo "$rl" | awk '{ print $3 }') bytes) and serves block 2 ($(echo "$b2" | cut -c1-12)...)"
else bad "block ring: ${rl:-no rpc_ring line}, block 2 ${b2:-missing}"; fi
old=0x1
for c in "eth_getProof|[\"$A\",[],\"latest\"]" "eth_getBalance|[\"$A\",\"$old\"]" \
    "eth_getTransactionCount|[\"$A\",\"$old\"]" "eth_call|[{\"to\":\"$P0\",\"data\":\"0x70a08231000000000000000000000000${A#0x}\"},\"$old\"]"; do
  m=${c%%|*}; p=${c#*|}
  t0=$(date +%s%3N); a=$(rpc "$m" "$p" 5); t1=$(date +%s%3N)
  if echo "$a" | jq -e 'has("result") or has("error")' > /dev/null 2>&1; then ok "$m answered in $((t1 - t0)) ms: $(echo "$a" | jq -c '.error // "result"' | cut -c1-80)"
  else bad "$m: no answer in 5 s"; fi
done
h0=$(head_n 1); last=
for i in 1 2 3 4 5; do
  sleep 1
  t0=$(date +%s%3N); h=$(head_n 1); t1=$(date +%s%3N)
  if [ -n "$h" ]; then last=$h; else bad "eth_blockNumber $i: no answer within 1 s"; fi
done
if [ -n "$h0" ] && [ -n "$last" ] && [ $((last)) -gt $((h0)) ]; then ok "eth_blockNumber answered within 1 s, head $((h0)) -> $((last))"
else bad "eth_blockNumber: head ${h0:-none} -> ${last:-none}"; fi
# the mempool process: the leader's child with children of its own (its
# front workers)
mp=
for c in $(pgrep -P "$VPID"); do [ -n "$(pgrep -P "$c")" ] && { mp=$c; break; }; done
if [ -z "$mp" ]; then bad "no mempool process under $VPID"; exit 1; fi
kill -9 "$mp"
end=$(( $(date +%s) + 5 ))
while kill -0 "$VPID" 2> /dev/null && [ "$(date +%s)" -lt $end ]; do sleep 0.2; done
if kill -0 "$VPID" 2> /dev/null; then bad "the node runs on 5 s after its mempool process was killed"
elif grep -q 'mempool process exited' "$PFX.err" "$PFX.out" 2> /dev/null; then ok "the node stopped when its mempool process died: $(grep -h 'mempool process exited' "$PFX.err" "$PFX.out" | head -n 1 | cut -c1-120)"
else bad "the node stopped without the mempool process line"; fi
exit $fail
