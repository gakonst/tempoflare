#!/bin/sh
# Builds only the node import driver (as src-tl/node/check.sh does) into <out>.
# usage: scripts/node-witness/build-import.sh <tlc> <out bin>   (env as check.sh)
set -eu
TLC=$1; O=$2
S=src-tl
. "$S/node/sources.sh" > /dev/null
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$O" > /dev/null
