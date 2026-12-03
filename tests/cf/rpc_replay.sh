#!/bin/sh
# tests/cf/rpc_replay.sh [CORE.wasm]: the JSON-RPC served from the node's own
# blocks and state (tempolang's node RPC, src-tl/cf/rpc.tl), offline, against
# rpc.tempo.xyz's recorded answers (tests/cf/rpc_compare.mjs: results equal
# after JSON normalization, errors by code):
#   1. the wasm core (scripts/cf-rpc-core.sh) fed mainnet's genesis and
#      blocks 1..39 (tempolang tests/node/vectors/presto_genesis.txt.gz), then
#      each request as an RPC event (tests/cf/rpc_host.mjs); again with the
#      requests sent to a fresh instance over the same tables, so it serves
#      the blocks it read back from SQLite (fixtures/rpc_genesis_39)
#   2. the x86 follower over the cf store (STATE_FILES=cf with the RPC
#      linked, scripts/cf-follow-build.sh) from the TLSNAP02 of block 3840,
#      blocks 3841..4260 as R lines, then the requests as J lines
#      (fixtures/rpc_mainnet_4260)
# Requests per set: eth_blockNumber, eth_chainId, eth_getBlockByNumber
# (false and true) for the head and the blocks below it, eth_getBalance,
# eth_getTransactionCount, eth_getCode, eth_getStorageAt and TIP-20 eth_call
# views (rpc_compare.mjs gen).
set -eu
core=${1:-target/cf/rpc.wasm}
d=$(dirname "$0")
F=$d/fixtures
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
for m in fresh restart; do
  a=; [ "$m" = restart ] && a=--restart
  node "$d/rpc_host.mjs" "$core" --lines tests/node/vectors/presto_genesis.txt.gz --reqs "$F/rpc_genesis_39.reqs.jsonl" $a > "$W/g.log" 2> "$W/g.err" || { cat "$W/g.err" >&2; exit 1; }
  node "$d/rpc_compare.mjs" cmp --reqs "$F/rpc_genesis_39.reqs.jsonl" --fixture "$F/rpc_genesis_39.ref.json.gz" --answers "$W/g.log" > "$W/g.cmp" || { cat "$W/g.cmp" >&2; exit 1; }
  echo "wasm $m: $(tail -n 1 "$W/g.cmp")"
done
nice sh scripts/cf-follow-build.sh tests/store/tlc "$W/nf" > /dev/null
gzip -dc tests/node/vectors/mainnet_3840.snap.gz > "$W/m.snap"
gzip -dc tests/node/vectors/mainnet_3841_4260.rlp.gz > "$W/m.rlp"
{ echo "C 4217"; echo "H 0"; echo "Q 100000 0"; echo "U $W/m.snap"; node "$d/rlp_lines.mjs" "$W/m.rlp"; sed 's/^/J /' "$F/rpc_mainnet_4260.reqs.jsonl"; } | "$W/nf" > "$W/x.log" 2>&1 || :
grep -q '^summary .* all_ok=420 ' "$W/x.log" || { echo "x86: not all 420 blocks ok: $(grep '^summary' "$W/x.log" | tail -1 | cut -c1-200)" >&2; exit 1; }
node "$d/rpc_compare.mjs" cmp --reqs "$F/rpc_mainnet_4260.reqs.jsonl" --fixture "$F/rpc_mainnet_4260.ref.json.gz" --answers "$W/x.log" > "$W/x.cmp" || { cat "$W/x.cmp" >&2; exit 1; }
echo "x86: $(tail -n 1 "$W/x.cmp")"
echo "rpc_replay: wasm (fresh and after a restart) and x86 answers equal rpc.tempo.xyz's"
