#!/bin/sh
# Upstream proof nodes for the witness build's eth_getProof: reads the
# follower's "proof_miss <eth_getProof request>" lines (node/rpc_proof_sparse.tl:
# a request at the head whose path reached a trie node the block's witness
# did not carry; plain request lines work too), asks <rpc> the same
# requests and prints every node of their answers' account and storage
# proofs as "M <rlp node hex>" lines, deduplicated, for the follower's
# input (drivers/node_follow.tl). The follower keys each node by its
# keccak and reaches it only through the hash its parent holds in the
# head block's post-state trie, whose root it checks against the header,
# so an answer for another block or a wrong node is never served.
# usage: scripts/node-witness/fetch-proofs.sh <rpc url> < misses > m-lines
# env: PROOF_BATCH (default 40) requests per JSON-RPC batch
set -eu
RPC=$1; PROOF_BATCH=${PROOF_BATCH:-40}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
sed 's/^proof_miss //' | grep '"eth_getProof"' | jq -c '{jsonrpc: "2.0", method, params}' | awk '!seen[$0]++' |
  awk '{ sub(/^\{/, "{\"id\":" NR ","); print }' > "$T/q" || true
[ -s "$T/q" ] || exit 0
split -a 4 -l "$PROOF_BATCH" "$T/q" "$T/c."
for c in "$T"/c.*; do
  jq -sc . "$c" > "$c.json"
  n=0
  until curl -sf -m 60 -X POST -H 'content-type: application/json' --data @"$c.json" "$RPC" > "$c.out" &&
      jq -e 'type == "array"' "$c.out" > /dev/null; do
    n=$((n+1)); [ "$n" -lt 5 ] || { echo "fetch-proofs: rpc failed" >&2; exit 1; }; sleep 1
  done
done
cat "$T"/c.*.out | jq -r '.[] | .result // empty | (.accountProof[], .storageProof[].proof[]) | "M " + ltrimstr("0x")' | awk '!seen[$0]++'
