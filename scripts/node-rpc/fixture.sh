#!/bin/sh
# (scripts/node-rpc/record.sh records a node's answers to queries.sh's requests;
# this records the chain itself: its block stream and what is in it)
# Records a tempo chain's blocks first..last as RPC parity fixtures in <out dir>:
#   follow.txt.gz   the tl follower's input, as scripts/mixnet/tl-follow.sh
#                   feeds drivers/node_follow.tl: with first = 0, the genesis
#                   lines (src-tl/node/genesis.sh without G, then "E <epoch>"),
#                   then src-tl/node/fetch.sh lines (PRE=0: no prestate, every
#                   state root computed from genesis)
#   genesis.json.gz the chain's genesis (GENESIS)
#   blocks.jsonl.gz one JSON object per block: number, hash, parentHash,
#                   timestamp, miner, gasUsed, baseFee, and its txs (hash, index,
#                   type, from, to, nonce, nonceKey, contractAddress, status,
#                   gasUsed, feeToken, feePayer, and each log's address and
#                   topics), and touched: every account the block read or wrote
#                   with its slots (prestateTracer diffMode: pre and post)
#   index.txt.gz    flat, deduplicated lines for a query generator:
#                   T <hash> <block> <index> <type> <from> <to|-> <status>
#                   (block and index decimal, type and status as the RPC's hex)
#                   C <contract address> <creating tx hash>
#                   A <account>          (senders, recipients, touched accounts)
#                   S <account> <slot>   (touched slots)
#                   L <log address> <topic0|->
#                   B <number> <hash>
#   manifest.json   chain id, range, block hashes at both ends, counts
#   verdicts.txt.gz with VERIFY=<built node_follow>: its lines over follow.txt
# usage: scripts/node-rpc/fixture.sh <rpc url> <first> <last> <out dir>
# env: GENESIS (genesis.json; needed when first = 0), VERIFY (a node_follow binary)
set -eu
RPC=$1; FIRST=$2; LAST=$3; O=$4
[ -z "${VERIFY:-}" ] || [ -x "$VERIFY" ] || { echo "fixture: VERIFY $VERIFY is not an executable" >&2; exit 2; }
R=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$O"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
COUNT=$((LAST - FIRST + 1))
# follower input
{ if [ "$FIRST" = 0 ]; then
    [ -n "${GENESIS:-}" ] || { echo "fixture: GENESIS is needed from block 0" >&2; exit 2; }
    sh "$R/src-tl/node/genesis.sh" "$GENESIS" "$RPC" | grep -v '^G '
    echo "E $(jq -r .config.epochLength "$GENESIS")"
    [ "$COUNT" -le 1 ] || PRE=0 sh "$R/src-tl/node/fetch.sh" "$RPC" 1 $((COUNT - 1))
  else
    PRE=0 CHAIN=1 sh "$R/src-tl/node/fetch.sh" "$RPC" "$FIRST" "$COUNT"
  fi; } > "$T/follow.txt"
[ -z "${GENESIS:-}" ] || gzip -9c "$GENESIS" > "$O/genesis.json.gz"
# blocks, receipts and prestate diffs, 20 blocks per JSON-RPC batch
n=$FIRST
: > "$T/blocks.jsonl"
while [ "$n" -le "$LAST" ]; do
  req="["; sep=""; j=0
  while [ $j -lt 20 ] && [ "$n" -le "$LAST" ]; do
    h=$(printf '0x%x' "$n")
    req="$req$sep{\"jsonrpc\":\"2.0\",\"id\":$((3 * n)),\"method\":\"eth_getBlockByNumber\",\"params\":[\"$h\",true]}"
    req="$req,{\"jsonrpc\":\"2.0\",\"id\":$((3 * n + 1)),\"method\":\"eth_getBlockReceipts\",\"params\":[\"$h\"]}"
    # genesis is not traceable: block 0 gets a placeholder call in the trace's place
    if [ "$n" = 0 ]; then tr="\"eth_chainId\",\"params\":[]"
    else tr="\"debug_traceBlockByNumber\",\"params\":[\"$h\",{\"tracer\":\"prestateTracer\",\"tracerConfig\":{\"diffMode\":true}}]"; fi
    req="$req,{\"jsonrpc\":\"2.0\",\"id\":$((3 * n + 2)),\"method\":$tr}"
    sep=","; n=$((n + 1)); j=$((j + 1))
  done
  tries=0
  until out=$(curl -sf -m 120 -X POST -H 'content-type: application/json' --data "$req]" "$RPC") \
      && printf '%s' "$out" | jq -e 'all(.[]; .result != null)' > /dev/null; do
    tries=$((tries + 1)); [ $tries -lt 30 ] || { echo "fixture: fetch failed at $n" >&2; exit 1; }; sleep 2
  done
  printf '%s' "$out" | jq -c 'def chunks($n): range(0; length; $n) as $i | .[$i:$i + $n]; sort_by(.id) | chunks(3) | (.[0].result) as $b | (.[1].result) as $r | (.[2].result) as $t
    | ($r | map({key: .transactionHash, value: .}) | from_entries) as $rc
    | {number: $b.number, hash: $b.hash, parentHash: $b.parentHash, timestamp: $b.timestamp, miner: $b.miner,
       gasUsed: $b.gasUsed, baseFee: $b.baseFeePerGas,
       txs: [$b.transactions[] | . as $x | $rc[$x.hash] as $y
         | {hash, index: .transactionIndex, type, from, to, nonce, nonceKey: (.nonceKey // null),
            contractAddress: $y.contractAddress, status: $y.status, gasUsed: $y.gasUsed,
            feeToken: ($y.feeToken // .feeToken // null), feePayer: ($y.feePayer // null),
            logs: [$y.logs[] | {address, topics}]}],
       touched: (reduce ((if ($t | type) == "array" then $t else [] end)[] | (.result // {}) | ((.pre // {}), (.post // {})) | to_entries[]) as $e ({};
         .[$e.key] = ((.[$e.key] // []) + (($e.value.storage // {}) | keys) | unique)))}' >> "$T/blocks.jsonl"
done
jq -r 'def num: ltrimstr("0x") | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
  walk(if type == "string" then ascii_downcase else . end)
  | "B \(.number | num) \(.hash)",
  ((.number | num) as $n | .txs[] | "T \(.hash) \($n) \(.index | num) \(.type) \(.from) \(.to // "-") \(.status)",
     (if .contractAddress then "C \(.contractAddress) \(.hash)" else empty end),
     "A \(.from)", (if .to then "A \(.to)" else empty end),
     (.logs[] | "L \(.address) \(.topics[0] // "-")")),
  (.touched | to_entries[] | "A \(.key)", (.key as $a | .value[] | "S \($a) \(.)"))' "$T/blocks.jsonl" \
  | awk '!seen[$0]++' > "$T/index.txt"
gzip -9c "$T/follow.txt" > "$O/follow.txt.gz"
gzip -9c "$T/blocks.jsonl" > "$O/blocks.jsonl.gz"
gzip -9c "$T/index.txt" > "$O/index.txt.gz"
CHAINID=$(printf '%d' "$(curl -sf -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "$RPC" | jq -r .result)")
jq -s --argjson chain "$CHAINID" --argjson first "$FIRST" --argjson last "$LAST" '{
    chainId: $chain, first: $first, last: $last, firstHash: .[0].hash, lastHash: .[-1].hash,
    blocks: length, blocksWithTxs: (map(select((.txs | length) > 0)) | length),
    txs: (map(.txs | length) | add), failedTxs: (map(.txs[] | select(.status == "0x0")) | length),
    maxTxsPerBlock: (map(.txs | length) | max),
    txTypes: (reduce (.[].txs[].type) as $t ({}; .[$t] += 1)),
    contractsCreated: (map(.txs[] | select(.contractAddress != null)) | length),
    logs: (map(.txs[].logs | length) | add)}' "$T/blocks.jsonl" > "$O/manifest.json"
if [ -n "${VERIFY:-}" ]; then
  "$VERIFY" < "$T/follow.txt" > "$T/verdicts.txt" || true
  tail -1 "$T/verdicts.txt" >&2
  gzip -9c "$T/verdicts.txt" > "$O/verdicts.txt.gz"
fi
echo "fixture: $(jq -c '{first, last, blocks, txs, failedTxs, txTypes}' "$O/manifest.json"), $(du -cb "$O"/*.gz | tail -1 | cut -f1) bytes gzipped"
