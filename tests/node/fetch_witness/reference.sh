#!/bin/sh
# Witness vectors for the stateless state root (node/state_store.tl): the
# lines of node/fetch.sh (PRE=1 FROM=1: B/T/F/A/S/R) plus, before each R,
#   W <rlp trie node hex>
# the account and storage trie nodes of eth_getProof at block N-1 for every
# account of the block's A lines (with its S slots) and the EIP-2935 history
# account with slot (N-1) % 8191, deduplicated per block. The first W line of
# a block is the parent state root node.
# usage: fetch_witness.sh <rpc url> <first block> <count> > vectors.txt
# eth_getProof only answers within the RPC's proof window (rpc.tempo.xyz:
# about 4500 blocks behind head), so fetch recent ranges promptly.
# PROOF_BATCH (default 40): eth_getProof calls per JSON-RPC batch request;
# PROOF_JOBS (default 4): batch requests in flight. Lower PROOF_BATCH for an
# RPC that caps batch size or times out on large batches.
set -eu
RPC=$1; FIRST=$2; COUNT=$3
PROOF_BATCH=${PROOF_BATCH:-40}; PROOF_JOBS=${PROOF_JOBS:-4}
for v in "$PROOF_BATCH" "$PROOF_JOBS"; do
  case "$v" in ''|*[!0-9]*|0) echo "PROOF_BATCH and PROOF_JOBS must be positive integers" >&2; exit 2;; esac
done
D=$(dirname "$0")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
PRE=1 FROM=1 sh "$D/fetch.sh" "$RPC" "$FIRST" "$COUNT" > "$T/base"
# one request line per (block, account): "<block> <addr> <slot,slot,...>"
awk -v H=0x0000f90827f1c53a10cb7a02335b175320002935 '
  function flush(  a, k) {
    hs = sprintf("%064x", (n - 1) % 8191)
    if (!(H in sl)) { order[++na] = H; sl[H] = "" }
    if (index(sl[H], hs) == 0) sl[H] = sl[H] (sl[H] == "" ? "" : ",") hs
    for (k = 1; k <= na; k++) { a = order[k]; print n, a, (sl[a] == "" ? "-" : sl[a]) }
    delete sl; delete order; na = 0
  }
  $1 == "B" { n = $2; na = 0 }
  $1 == "A" { a = tolower($2); if (!(a in sl)) { order[++na] = a; sl[a] = "" } }
  $1 == "S" { a = tolower($2); if (!(a in sl)) { order[++na] = a; sl[a] = "" }
              sl[a] = sl[a] (sl[a] == "" ? "" : ",") $3 }
  $1 == "R" { flush() }' "$T/base" > "$T/req"
split -a 4 -l "$PROOF_BATCH" "$T/req" "$T/chunk."
for c in "$T"/chunk.*; do
  jq -R -s -c 'split("\n") | map(select(length > 0) | split(" ")) | to_entries | map(
      {jsonrpc: "2.0", id: ((.value[0] | tonumber) * 1000 + .key), method: "eth_getProof",
       params: [.value[1], (if .value[2] == "-" then [] else (.value[2] | split(",") | map("0x" + .)) end),
                ("0x" + (((.value[0] | tonumber) - 1) as $p | [$p] | .[0] | tostring))]})' "$c" > "$c.json"
done
# block numbers as hex for the RPC
for c in "$T"/chunk.*.json; do
  jq -c 'map(.params[2] |= (ltrimstr("0x") | tonumber | . as $x |
     def hx: if . < 16 then ["0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"][.] else ((. / 16 | floor) | hx) + ([ "0","1","2","3","4","5","6","7","8","9","a","b","c","d","e","f"][. % 16]) end;
     "0x" + ($x | hx)))' "$c" > "$c.x"
done
ls "$T"/chunk.*.json.x | xargs -P "$PROOF_JOBS" -I{} sh -c '
  tries=0
  until curl -sf -m 120 -X POST -H "content-type: application/json" --data @{} "$0" > {}.out && jq -e "all(.[]; .result != null)" {}.out > /dev/null; do
    tries=$((tries+1)); [ $tries -lt 60 ] || { echo "proof fetch failed: {} $(head -c 300 {}.out)" >&2; exit 1; }; sleep 2
  done' "$RPC"
cat "$T"/chunk.*.out | jq -r 'sort_by(.id) | .[] | (.id / 1000 | floor) as $n | .result | (.accountProof[], .storageProof[].proof[]) | "\($n) \(.)"' \
  | awk '!seen[$0]++' > "$T/w"
awk -v W="$T/w" '
  BEGIN { while ((getline l < W) > 0) { split(l, f, " "); w[f[1]] = w[f[1]] "W " f[2] "\n" } }
  $1 == "B" { n = $2 }
  $1 == "R" { printf "%s", w[n] }
  { print }' "$T/base"

