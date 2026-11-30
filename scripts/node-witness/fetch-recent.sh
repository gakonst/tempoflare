#!/bin/sh
# Fetches the latest <count> Tempo blocks (or FIRST=<n> <count> blocks, still
# inside the RPC's eth_getProof window) through every vector pass into one
# file the node drivers read:
#   1. node/fetch_witness.sh   B/T/F/A/S/R (fetch.sh PRE=1 FROM=1) + W proof
#                              nodes at N-1 of every touched account/slot
#   2. node/fetch_state.sh     H/X/Y/Z post-state per block (prestateTracer
#                              diffMode; the import driver skips these, the
#                              state driver checks roots from them)
#   3. node/fetch_witness_fix.sh  W nodes for unwitnessed writes (created
#                              contracts, precompile-written slots) and for
#                              branch-collapse siblings of deleted slots
# usage: scripts/node-witness/fetch-recent.sh <rpc url> <count> [out]
#   (run from the repository root; out defaults to recent-<first>.txt)
# env: TLC     tl0 compiler (default target/release/tlc, else tlc on PATH),
#              for drivers/node_state*.tl
#      CRYPTO_DIR  keccak sources (default src-tl/crypto)
#      FIRST   first block (default head - LAG - count + 1)
#      LAG     blocks to stay behind head (default 2)
#      PROOF_BATCH  eth_getProof calls per batch request (default 40),
#      PROOF_JOBS   batch requests in flight (default 4); passed to steps 1 and 3
# rpc.tempo.xyz answers eth_getProof about 4500 blocks behind head (about
# 45 minutes) and serves debug_traceBlockByNumber / debug_getRawBlock; a
# 1000-block fetch takes a few minutes. Then (see docs/ARCHITECTURE.md, Node):
#   EXEC_DIR=... sh scripts/node-witness/build-import.sh <tlc> import
#   ./import < out        # executed / matched / unavailable state_root counts
set -eu
RPC=$1; COUNT=$2
S=src-tl; N=$S/node
WT=$(cd .. && pwd)
TLC=${TLC:-}
if [ -z "$TLC" ]; then
  if [ -x target/release/tlc ]; then TLC=target/release/tlc; else TLC=tlc; fi
fi
C=${CRYPTO_DIR:-}
if [ -z "$C" ]; then
  if [ -f "$S/crypto/keccak.tl" ]; then C=$S/crypto; else C=$WT/crypto/src-tl/crypto; fi
fi
rpc() { curl -sf -m 60 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[$2]}" "$RPC" | jq -r .result; }
HEAD=$(( $(rpc eth_blockNumber "") ))
FIRST=${FIRST:-$((HEAD - ${LAG:-2} - COUNT + 1))}
if [ $((HEAD - FIRST)) -gt 4000 ]; then echo "warning: block $FIRST is $((HEAD - FIRST)) behind head $HEAD (proof window ~4500)" >&2; fi
OUT=${3:-recent-$FIRST.txt}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
K="$C/keccak.tl $C/keccak_f.tl"
"$TLC" build0 $S/rt.tl $N/hex.tl $K $S/lib/mem.tl $S/lib/layout.tl $S/rlp.tl $N/rlp.tl $N/vectors.tl $S/fetch_live/state_units.tl $N/iface.tl $N/witness.tl $N/state_store.tl $N/state_api.tl $S/drivers/node_state.tl -o "$T/node_state" > /dev/null
"$TLC" build0 $S/rt.tl $N/hex.tl $K $S/lib/mem.tl $S/lib/layout.tl $N/rlp.tl $N/vectors.tl $S/drivers/node_state_grind.tl -o "$T/grind" > /dev/null
echo "blocks $FIRST..$((FIRST + COUNT - 1)) (head $HEAD)" >&2
sh "$N/fetch_witness.sh" "$RPC" "$FIRST" "$COUNT" > "$T/w.txt"
echo "witness: $(grep -c '^W ' "$T/w.txt") nodes; oldest block now $(( $(rpc eth_blockNumber "") - FIRST )) behind head" >&2
sh "$N/fetch_state.sh" "$RPC" "$T/w.txt" > "$T/s.txt"
sh "$N/fetch_witness_fix.sh" "$RPC" "$T/node_state" "$T/grind" "$T/s.txt" "$T/w.txt"
cat "$T/s.txt" > "$OUT"
echo "wrote $OUT: $(grep -c '^B ' "$OUT") blocks, $(grep -c '^W ' "$OUT") W lines" >&2
