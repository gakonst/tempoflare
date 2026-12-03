#!/bin/sh
# scripts/cf-ingest-core.sh [OUT.wasm]: the block ingest's test core:
# src-tl/cf/ingest.tl (blocks from eth_getBlockByNumber and their
# certificates, no witnesses, traces, proofs or debug_* calls) over
# tempolang's stateless follower with no witness and no state store
# (tests/cf/ingest_step.tl), so it checks every block's header, body,
# transactions root, senders and certificate but not its execution. The
# full-state core links the same ingest.tl over the cf store. Default OUT:
# target/cf/ingest.wasm. CF_MEM_MIB, CF_ARENA_MIB and TL0C as for
# scripts/cf-follow-core.sh.
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$R/target/cf/ingest.wasm}
case $out in /*) ;; *) out=$PWD/$out ;; esac
mkdir -p "$(dirname "$out")"
if [ -f "$R/scripts/tree.sh" ]; then T=$(sh "$R/scripts/tree.sh"); else T=$R; fi
cd "$T"
CF_TAIL="src-tl/cf/badring.tl src-tl/cf/hist_none.tl src-tl/cf/ingest.tl tests/cf/ingest_step.tl" sh scripts/node-follow/build.sh "$T/scripts/cf-tlc.sh" "$out" > /dev/null
echo "cf-ingest-core: $out $(wc -c < "$out") bytes, memory ${CF_MEM_MIB:-100} MiB" >&2
