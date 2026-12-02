#!/bin/sh
# scripts/cf-follow-build.sh TLC OUT: tempolang's follower over tempoflare's
# store (src-tl/cf: the Durable Object's SQLite rows behind fixed caches),
# built by tempolang's scripts/node-follow/build.sh with its embedder hooks:
# STATE_FILES (the state backend's files), SNAP_FILES (TLSNAP02 into the
# store) and RPC_STATE_FILES. Run inside the tree (scripts/tree.sh).
set -eu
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
STATE_FILES="$S/cf/store_cfg.tl $S/cf/pg_sim.tl $S/cf/store.tl $S/cf/state_cf.tl $W/sf_exec.tl" \
SNAP_FILES="$S/cf/snap_import.tl $S/cf/snap_cf.tl $S/store/trie_async_stub.tl" \
RPC_STATE_FILES="$S/node/rpc_state_full.tl $S/node/rpc_proof_disk3.tl" \
  sh scripts/node-follow/build.sh "$1" "$2"
