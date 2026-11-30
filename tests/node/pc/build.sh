#!/bin/sh
# Builds the node import driver alone (check.sh's import line) into $1.
# usage: tests/node/pc/build.sh <out binary> [tlc]  (env as check.sh)
set -eu
O=$1
TLC=${2:-$PWD/tests/crypto/tlc.sh}
S=src-tl
CRYPTO_DIR=${CRYPTO_DIR:-src-tl/crypto}
STORE_DIR=${STORE_DIR:-src-tl/store}
EXEC_DIR=${EXEC_DIR:-src-tl/exec}
export CRYPTO_DIR STORE_DIR EXEC_DIR
. "$S/node/sources.sh" > /dev/null
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$O"
