#!/bin/sh
# scripts/cf-tlc.sh build0 FILES... -o OUT: the compiler front that
# scripts/cf-follow-core.sh hands tempolang's scripts/node-follow/build.sh,
# so tempolang's own build list (node/sources.sh) picks the follower's
# files. It turns that list into the Chain DO core's and builds it with
# tlc build0 wasm-tf:
#   - without the JSON-RPC (node/rpc*.tl, ws.tl, adm_fast.tl, sha1.tl):
#     src-tl/cf/norpc.tl stands in for what the follower calls of it;
#     CF_NODE_RPC=1 keeps it as the validator builds link it, without
#     tracing (node/rpc_trace_none.tl and src-tl/cf/rpc_notrace.tl in place
#     of node/rpc_trace*.tl), and puts src-tl/cf/rpc.tl (the RPC event
#     answered by it, its blocks in SQLite) wherever the list names
#     src-tl/cf/norpc.tl
#   - node/state_api.tl as the state front, ahead of the precompiles, in
#     place of the RPC's tracing front (node/rpc_trace_state.tl)
#   - src-tl/cf/pg_wasm.tl in place of src-tl/cf/pg_sim.tl (the cf store's
#     x86 device): the host's pg_* imports are the device
#   - after the driver, src-tl/cf/abi.tl, json.tl, norpc.tl (or rpc.tl),
#     follow.tl, badring.tl, the planner (CF_PLAN, default src-tl/cf/plan.tl),
#     the state store's planner hooks (CF_NODES, default
#     src-tl/cf/nodes_none.tl: none), step.tl and follow_wasm.tl; CF_AFTER
#     replaces that whole list (scripts/cf-full-core.sh: the full-state
#     core's files), CF_TAIL replaces badring.tl to step.tl
#     (scripts/cf-ingest-core.sh: the block ingest's test core)
# TL0C (default seed/tlc) compiles; CF_MEM_MIB (default 100) is the memory,
# CF_ARENA_MIB (default 40) the arena (tl0c/wasm.tl TL_WASM_MEM, TL_WASM_ARENA).
set -eu
[ "${1:-}" = build0 ] || { echo "usage: cf-tlc.sh build0 FILES... -o OUT" >&2; exit 2; }
shift
files=
out=
rpc=${CF_NODE_RPC:-0}
while [ $# -gt 0 ]; do
  case $1 in
    -o) out=$2; shift 2; continue ;;
    src-tl/cf/pg_sim.tl) files="$files src-tl/cf/pg_wasm.tl" ;;
    src-tl/xe/xe_none.tl) if [ "${CF_TX_PROBE:-0}" = 1 ]; then files="$files src-tl/cf/tx_probe.tl"; else files="$files $1"; fi ;;
    src-tl/node/rpc_sink_none.tl) if [ "$rpc" = 1 ]; then files="$files src-tl/cf/rpc_sink_cf.tl"; fi ;;
    src-tl/node/rpc_trace*.tl) if [ "$rpc" = 1 ] && [ "$1" = src-tl/node/rpc_trace.tl ]; then files="$files src-tl/node/rpc_trace_none.tl src-tl/cf/rpc_notrace.tl"; fi ;;
    src-tl/node/rpc*.tl|*/src-tl/node/rpc*.tl|src-tl/node/ws.tl|src-tl/node/adm_fast.tl|src-tl/crypto/sha1.tl)
      if [ "$rpc" = 1 ]; then files="$files $1"; fi ;;
    src-tl/node/pc.tl) files="$files src-tl/node/state_api.tl $1" ;;
    src-tl/drivers/node_follow.tl) files="$files $1 ${CF_AFTER:-src-tl/cf/norpc.tl src-tl/cf/abi.tl src-tl/cf/json.tl src-tl/cf/follow.tl ${CF_TAIL:-src-tl/cf/badring.tl ${CF_PLAN:-src-tl/cf/plan.tl} ${CF_NODES:-src-tl/cf/nodes_none.tl} src-tl/cf/step.tl} src-tl/cf/follow_wasm.tl}" ;;
    *) files="$files $1" ;;
  esac
  shift
done
[ -n "$out" ] || { echo "cf-tlc.sh: no -o" >&2; exit 2; }
# CF_NODE_RPC=1: src-tl/cf/rpc.tl wherever the list names src-tl/cf/norpc.tl
if [ "$rpc" = 1 ]; then files=$(echo " $files " | sed 's| src-tl/cf/norpc.tl | src-tl/cf/rpc.tl |'); fi
# CF_FILES=FILE: the list as built, for tests/wasm/globals.mjs
if [ -n "${CF_FILES:-}" ]; then echo "$files" | tr ' ' '\n' | sed '/^$/d' > "$CF_FILES"; fi
tl0c=${TL0C:-seed/tlc}
tmp="$out.tmp.$$"
# shellcheck disable=SC2086
for f in $files; do cat "$f"; printf '\n\034'; done |
  TL_WASM_MEM=${CF_MEM_MIB:-100} TL_WASM_ARENA=${CF_ARENA_MIB:-40} "$tl0c" build0 wasm-tf > "$tmp" || { rm -f "$tmp"; echo "cf-tlc.sh: $tl0c rejected the core" >&2; exit 1; }
mv "$tmp" "$out"
