#!/bin/bash
# xe_chain.sh <rpc url> <out>: a node's chain over its JSON-RPC, block 0 to
# the head it reports, for a STATE_FILES=full validator to import
# (scripts/engine/xe_box.sh verify): <out> has "<n> <hash> <stateRoot>
# <receiptsRoot> <txs>" per height, <out>.br the node input's B and R lines
# (the block's number and hash, then its raw bytes: debug_getRawBlock), as
# tests/node/pipe_devnet/run.sh's chain() writes them. BATCH (4) blocks a
# request: a block of 30,000 transactions is ~10 MB of hex. XE_CHAIN_RAW=0:
# <out> only (no raw blocks, no <out>.br), for a check of the chain's hashes
# and transaction counts (xe_box.sh run: verify replays the block store).
set -u
url=$1; out=$2; B=${BATCH:-4}; RAW=${XE_CHAIN_RAW:-1}
rpc() { curl -s -m 300 -X POST -H 'content-type: application/json' --data-binary @- "$url"; }
last=$(echo '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | rpc | jq -r '.result // empty')
[ -n "$last" ] || { echo "xe_chain: no eth_blockNumber from $url" >&2; exit 1; }
last=$((last))
: > "$out"; [ "$RAW" = 0 ] || : > "$out.br"
a=0
while [ $a -le "$last" ]; do
  b=$((a + B - 1)); [ $b -le "$last" ] || b=$last
  seq $a $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
    rpc | jq -r 'sort_by(.id)[] | if .result then "\(.id) \(.result.hash) \(.result.stateRoot) \(.result.receiptsRoot) \(.result.transactions | length)" else "\(.id) missing" end' > "$out.h" || { echo "xe_chain: blocks $a..$b: no answer" >&2; exit 1; }
  : > "$out.r"
  if [ "$RAW" != 0 ]; then
    seq $a $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"debug_getRawBlock\",\"params\":[\"0x%x\"]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
      rpc | jq -r 'sort_by(.id)[] | "\(.id) \(.result // "missing")"' > "$out.r" || { echo "xe_chain: raw blocks $a..$b: no answer" >&2; exit 1; }
  fi
  if grep -q missing "$out.h" "$out.r"; then echo "xe_chain: blocks $a..$b: $(cat "$out.h" "$out.r" | grep -c missing) answers missing" >&2; exit 1; fi
  cat "$out.h" >> "$out"
  [ "$RAW" = 0 ] || awk 'NR == FNR { h[$1] = $2; next } { print "B", $1, h[$1], 0; print "R", $2 }' "$out.h" "$out.r" >> "$out.br"
  a=$((b + 1))
done
rm -f "$out.h" "$out.r"
echo "xe_chain: blocks 0..$last ($(awk '{ s += $5 } END { print s + 0 }' "$out") transactions) from $url"
