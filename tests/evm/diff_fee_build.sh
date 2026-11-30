#!/usr/bin/env bash
# Builds the fee-mode statedump (tests/evm/diff.sh FEES=1): the tl-exec build
# list with the node's handler.tl, node precompiles (pc*.tl) and the node files
# they need in place of tempo_iface_stub.tl, plus dump.tl, drivers/diff_fee.tl
# and drivers/statedump.tl. The node side comes from NODE (default this tree,
# which holds the node; or another tree to take its node), its file
# selection from NODE/src-tl/node/sources.sh with
# EXEC_DIR = this tree. Node files are never edited: statetest.tl's and
# dump.tl's K_TX (a node codec name too) is renamed in staged copies.
#   tests/evm/diff_fee_build.sh TLC OUT
set -euo pipefail
TLC=$1
OUTBIN=$2
root=$(cd "$(dirname "$0")/../.." && pwd)
NODE=${NODE:-$root}
[ -f "$NODE/src-tl/node/handler.tl" ] || { echo "no node tree at $NODE (set NODE)" >&2; exit 2; }
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
for f in statetest.tl dump.tl; do sed 's/\bK_TX\b/ST_K_TX/g' "$root/src-tl/exec/$f" > "$stage/$f"; done
cd "$NODE"
S=src-tl
EXEC_DIR=$root/src-tl/exec CRYPTO_DIR=$root/src-tl/crypto . src-tl/node/sources.sh >/dev/null
TL0C=$TLC "$root/scripts/build0.sh" -o "$OUTBIN" $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl \
    $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE \
    "$stage/statetest.tl" "$stage/dump.tl" "$root/src-tl/exec/drivers/diff_fee.tl" "$root/src-tl/exec/drivers/statedump.tl"
echo "node: $NODE $(git -C "$NODE" rev-parse --short HEAD)"
