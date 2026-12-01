#!/bin/sh
# scripts/cf-follow-core.sh [OUT.wasm]: the Chain DO core, tempolang's
# stateless witness follower (scripts/node-follow/build.sh with no
# STATE_FILES: node/witness.tl + node/state_store.tl) as the host ABI's step
# machine (src-tl/cf/follow.tl), built by tlc build0 wasm-tf through
# scripts/cf-tlc.sh in the tree (scripts/tree.sh). Default OUT:
# target/cf/follow.wasm. CF_MEM_MIB (100) and CF_ARENA_MIB (40) size its
# memory; TL0C picks the compiler (default the submodule's seed/tlc).
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$R/target/cf/follow.wasm}
case $out in /*) ;; *) out=$PWD/$out ;; esac
mkdir -p "$(dirname "$out")"
# from the checkout, lay the tree; from inside it (scripts/test.sh), use it
if [ -f "$R/scripts/tree.sh" ]; then T=$(sh "$R/scripts/tree.sh"); else T=$R; fi
cd "$T"
sh scripts/node-follow/build.sh "$T/scripts/cf-tlc.sh" "$out" > /dev/null
echo "cf-follow-core: $out $(wc -c < "$out") bytes, memory ${CF_MEM_MIB:-100} MiB" >&2
