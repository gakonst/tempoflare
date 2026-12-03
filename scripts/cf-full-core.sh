#!/bin/sh
# scripts/cf-full-core.sh [OUT.wasm]: the Chain DO core with the full
# mainnet state, no witnesses: tempolang's follower (drivers/node_follow.tl,
# scripts/node-follow/build.sh) over the cf store in the Durable Object's
# SQLite (STATE_FILES: src-tl/cf/store.tl and cf/state_cf.tl, the device the
# host's pg_* imports through cf/dev_wasm.tl and the write-back layer
# cf/pg_defer.tl, which lets the ingest commit every few blocks), the snapshot pushed in as
# admin events (SNAP_FILES: cf/snap_import.tl, cf/snap_wasm.tl; cf/full.tl),
# behind the host ABI's step machine (cf/step_full.tl, cf/full_wasm.tl).
# Blocks come from the ingest, CF_INGEST (default src-tl/cf/ingest_none.tl:
# none, only the "#lines" test feed), which fetches only blocks and
# finalization certificates; RPC methods nobody else answers go to CF_RPC
# (default src-tl/cf/rpc_none.tl). No witness, proof, trace or planner
# files are linked. Default OUT: target/cf/full.wasm.
#
# Memory: CF_MEM_MIB (default 120) is the declared memory, CF_ARENA_MIB
# (default 28) its arena; CF_STORE_CFG (default src-tl/cf/store_cfg_wasm.tl)
# sizes the store's caches. Measured over a mainnet snapshot and its next
# blocks (tests/cf/full_host.mjs): the heap ends at 83.1 MiB and the arena
# uses 23.9 MiB, and cf/pg_defer.tl's write-back table takes 3.8 MiB more,
# so 120 / 28 leaves about 5 MiB of heap and 4.1 MiB of arena.
# TL0C picks the compiler (default seed/tlc).
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$R/target/cf/full.wasm}
case $out in /*) ;; *) out=$PWD/$out ;; esac
mkdir -p "$(dirname "$out")"
# from the checkout, lay the tree; from inside it (scripts/test.sh), use it
if [ -f "$R/scripts/tree.sh" ]; then T=$(sh "$R/scripts/tree.sh"); else T=$R; fi
cd "$T"
S=src-tl
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
# sf_exec_full: the executor's full-state switch, as node/sources.sh writes it
if grep -q '^var na_full_state: NaFull' $S/exec/node_adapter.tl 2>/dev/null; then
  echo 'fn sf_exec_full() -> u64 { na_full_state = NaFull.Full; return 0; }' > "$W/sf_exec.tl"
elif grep -q '^var na_full_state' $S/exec/node_adapter.tl 2>/dev/null; then
  echo 'fn sf_exec_full() -> u64 { na_full_state = 1; return 0; }' > "$W/sf_exec.tl"
else
  echo 'fn sf_exec_full() -> u64 { return 0; }' > "$W/sf_exec.tl"
fi
# the RPC's state seam: with the JSON-RPC, blocks past the ring and state
# at older blocks from the pages (cf/rpc_state_cf.tl, cf/rpc_proof_cf.tl
# over cf/hist.tl); without it, tempolang's (never linked: cf-tlc.sh drops
# node/rpc*.tl)
RSF="$S/node/rpc_state_full.tl $S/node/rpc_proof_disk3.tl"
if [ "${CF_NODE_RPC:-0}" = 1 ]; then RSF="$S/cf/rpc_state_cf.tl $S/cf/rpc_proof_cf.tl"; fi
export CF_MEM_MIB=${CF_MEM_MIB:-120}
export CF_ARENA_MIB=${CF_ARENA_MIB:-28}
STATE_FILES="${CF_STORE_CFG:-$S/cf/store_cfg_wasm.tl} $S/cf/dev_wasm.tl $S/cf/hist.tl $S/cf/pg_defer.tl $S/cf/store.tl $S/cf/state_cf.tl $W/sf_exec.tl" \
SNAP_FILES="$S/cf/snap_import.tl $S/cf/snap_wasm.tl $S/store/trie_async_stub.tl" \
RPC_STATE_FILES="$RSF" \
  CF_AFTER="$S/cf/norpc.tl $S/cf/abi.tl $S/cf/json.tl $S/cf/follow.tl $S/cf/full.tl ${CF_INGEST:-$S/cf/ingest_none.tl} ${CF_RPC:-$S/cf/rpc_none.tl} $S/cf/step_full.tl $S/cf/full_wasm.tl" \
  sh scripts/node-follow/build.sh "$T/scripts/cf-tlc.sh" "$out" > /dev/null
echo "cf-full-core: $out $(wc -c < "$out") bytes, memory $CF_MEM_MIB MiB, arena $CF_ARENA_MIB MiB" >&2
