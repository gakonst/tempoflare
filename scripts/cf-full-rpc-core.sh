#!/bin/sh
# scripts/cf-full-rpc-core.sh [OUT.wasm]: the Chain DO core as deployed:
# scripts/cf-full-core.sh (the full mainnet state in the DO's SQLite, the
# snapshot import) with the block ingest (src-tl/cf/badring.tl,
# src-tl/cf/ingest.tl: blocks and finalization certificates only) and
# tempolang's node JSON-RPC (CF_NODE_RPC=1, src-tl/cf/rpc.tl in place of
# norpc.tl, src-tl/cf/rpc_full.tl as the methods' fallback), so one core
# follows mainnet with every check on and answers eth_blockNumber,
# eth_getBlockByNumber, eth_getBalance, eth_call, eth_getCode,
# eth_getStorageAt, eth_getTransactionCount, receipts and logs at its head.
# Default OUT: target/cf/full-rpc.wasm. CF_MEM_MIB and CF_ARENA_MIB as in
# cf-full-core.sh (120 and 28): the store's caches (store_cfg_wasm.tl) leave
# the RPC's 9.25 MiB of heap room in that budget.
#
#   sh scripts/cf-full-rpc-core.sh && sh scripts/deploy.sh app target/cf/full-rpc.wasm
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$R/target/cf/full-rpc.wasm}
case $out in /*) ;; *) out=$PWD/$out ;; esac
CF_TX_PROBE=${CF_TX_PROBE:-1} CF_NODE_RPC=1 CF_RPC=src-tl/cf/rpc_full.tl \
  CF_INGEST="src-tl/cf/badring.tl src-tl/cf/ingest.tl" \
  exec sh "$R/scripts/cf-full-core.sh" "$out"
