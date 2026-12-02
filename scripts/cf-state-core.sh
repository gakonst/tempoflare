#!/bin/sh
# scripts/cf-state-core.sh [OUT.wasm]: the Chain DO core with state, the
# stateless witness follower of scripts/cf-follow-core.sh over a store of
# trie nodes in the Durable Object's SQLite (src-tl/cf/nodes.tl): proofs
# only for keys the store lacks, the window's new nodes written once per
# window. It is the same build with node/witness.tl's backing store
# (node/witness_store_none.tl) and the planner's hooks (CF_NODES,
# src-tl/cf/nodes_none.tl) both replaced by src-tl/cf/nodes.tl. Default
# OUT: target/cf/state.wasm. CF_MEM_MIB (100), CF_ARENA_MIB (40) and TL0C
# as for scripts/cf-follow-core.sh.
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$R/target/cf/state.wasm}
case $out in /*) ;; *) out=$PWD/$out ;; esac
mkdir -p "$(dirname "$out")"
# from the checkout, lay the tree; from inside it (scripts/test.sh), use it
if [ -f "$R/scripts/tree.sh" ]; then T=$(sh "$R/scripts/tree.sh"); else T=$R; fi
cd "$T"
# the witness table's backing store: nodes.tl in place of none
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cat > "$W/tlc.sh" <<EOF
#!/bin/sh
a=
for f in "\$@"; do
  case \$f in src-tl/node/witness_store_none.tl) ;; *) a="\$a \$f" ;; esac
done
# shellcheck disable=SC2086
exec sh "$T/scripts/cf-tlc.sh" \$a
EOF
chmod +x "$W/tlc.sh"
CF_NODES=src-tl/cf/nodes.tl sh scripts/node-follow/build.sh "$W/tlc.sh" "$out" > /dev/null
echo "cf-state-core: $out $(wc -c < "$out") bytes, memory ${CF_MEM_MIB:-100} MiB" >&2
