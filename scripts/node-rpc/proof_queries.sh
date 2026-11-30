#!/bin/sh
# eth_getProof requests for a chain's head (one JSON-RPC request per line):
# per account the blocks FIRST..LAST touched (their prestate traces), one
# request with every slot it touched plus absent ones, and one without
# keys; absent accounts; key forms (full words, quantities, decimal, "0x");
# the errors: block tags around the head, unknown blocks, missing or
# malformed params and more than 1024 keys; then older blocks (record with
# the node run with --rpc.eth-proof-window 5000, as rpc.tempo.xyz runs):
# per block b, every account it touched with its slots and an absent one,
# at b - 1 and at b.
# usage: scripts/node-rpc/proof_queries.sh <rpc url> <first> <last> > requests.jsonl
set -eu
RPC=$1; FIRST=$2; LAST=$3
H=$(mktemp -d); trap 'rm -rf "$H"' EXIT
b=$FIRST
: > "$H/req"
while [ "$b" -le "$LAST" ]; do
  printf '{"jsonrpc":"2.0","id":%d,"method":"debug_traceBlockByNumber","params":["0x%x",{"tracer":"prestateTracer"}]}\n' "$b" "$b" >> "$H/req"
  b=$((b + 1))
done
BATCH=20 sh "$(dirname "$0")/record.sh" "$RPC" "$H/req" > "$H/traces"
head=$(printf '0x%x' "$LAST")
hash=$(curl -sf -X POST -H 'content-type: application/json' \
  --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$head\",false]}" "$RPC" | jq -r .result.hash)
jq -c '.id as $b | .result[].result | to_entries[] | {b: $b, a: .key, s: ((.value.storage // {}) | keys)}' "$H/traces" |
  jq -sc 'group_by([.b, .a]) | map({b: .[0].b, a: .[0].a, s: (map(.s) | add | unique)}) | .[]' > "$H/touch"
jq -c '{a, s}' "$H/touch" |
  jq -sc 'group_by(.a) | map({a: .[0].a, s: (map(.s) | add | unique)}) | .[]' > "$H/accts"
jq -nc --arg head "$head" --arg hash "$hash" --slurpfile acc "$H/accts" '
  def q($p): {jsonrpc: "2.0", method: "eth_getProof", params: $p};
  ($acc | map(q([.a, (.s + ["0x00000000000000000000000000000000000000000000000000000000000000ff", "0x1234"]), $head]),
              q([.a, [], $head])) | .[]),
  (["0x1111111111111111111111111111111111111111", "0x000000000000000000000000000000000000dead",
    "0xfeedfacefeedfacefeedfacefeedfacefeedface"] | .[] | q([., ["0x0", "0x1"], $head])),
  q(["0x20c0000000000000000000000000000000000000", ["0x00", "0x1", "0x01", "1", "10", "0x", "0xA",
     "0x0000000000000000000000000000000000000000000000000000000000000001",
     "0000000000000000000000000000000000000000000000000000000000000002",
     "0x000000000000000000000000000000000000000000000000000000000000000001"], "latest"]),
  ([["latest"], ["safe"], ["finalized"], ["pending"], ["earliest"], [$head], ["0x0"], ["0x1"],
    [($head | ltrimstr("0x") | "0x" + .)], [{blockHash: $hash}], [{blockNumber: $head}],
    [{blockHash: "0x1111111111111111111111111111111111111111111111111111111111111111"}],
    [$hash], ["0xfffffff"], []] | .[] | q(["0x20c0000000000000000000000000000000000000", ["0x0"]] + .)),
  q(["0x20c0000000000000000000000000000000000000"]),
  q(["0x20c0000000000000000000000000000000000000", ["0xzz"], "latest"]),
  q(["0x20c0000000000000000000000000000000000000", "0x0", "latest"]),
  q(["0x20c00000000000000000000000000000000000", [], "latest"]),
  q(["0x20c0000000000000000000000000000000000000", [range(1025) | "0x\(.)"], "latest"])
' > "$H/out"
jq -c 'def q($p): {jsonrpc: "2.0", method: "eth_getProof", params: $p};
  . as $t | ([$t.b - 1, $t.b] | map(select(. >= 0)) | .[])
  | q([$t.a, ($t.s + ["0x00000000000000000000000000000000000000000000000000000000000000ff"]),
       ("0x" + ([recurse(if . >= 16 then ./16 | floor else empty end)] | map(. % 16) | reverse
        | map("0123456789abcdef"[.:.+1]) | join("")))])' "$H/touch" >> "$H/out"
awk '{ sub(/^\{/, "{\"id\":" NR ","); print }' "$H/out"
