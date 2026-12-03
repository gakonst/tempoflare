#!/bin/sh
# scripts/cf-rpc-core.sh [OUT.wasm]: a Chain DO core with full state and the
# JSON-RPC: tempolang's follower over the cf store (STATE_FILES=cf, the
# Durable Object's SQLite through the pg_* imports; scripts/cf-follow-build.sh's
# list) with tempolang's node RPC linked (scripts/cf-tlc.sh CF_NODE_RPC=1:
# src-tl/cf/rpc.tl answers the RPC event, its blocks kept in SQLite). Its
# planner is src-tl/cf/plan_lines.tl: no fetches, the follower's lines come
# as "#lines" feeds (tests/cf/rpc_replay.sh), so it serves what it was fed;
# a fetching full-state core links its own planner with the same CF_NODE_RPC=1.
# Default OUT: target/cf/rpc.wasm. CF_MEM_MIB (default 256), CF_ARENA_MIB
# (default 40) and TL0C as for scripts/cf-follow-core.sh.
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$R/target/cf/rpc.wasm}
case $out in /*) ;; *) out=$PWD/$out ;; esac
mkdir -p "$(dirname "$out")"
if [ -f "$R/scripts/tree.sh" ]; then T=$(sh "$R/scripts/tree.sh"); else T=$R; fi
cd "$T"
CF_MEM_MIB=${CF_MEM_MIB:-256} CF_NODE_RPC=1 CF_PLAN=src-tl/cf/plan_lines.tl \
  sh scripts/cf-follow-build.sh "$T/scripts/cf-tlc.sh" "$out" > /dev/null
echo "cf-rpc-core: $out $(wc -c < "$out") bytes, memory ${CF_MEM_MIB:-256} MiB" >&2
