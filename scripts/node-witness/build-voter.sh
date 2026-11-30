#!/bin/sh
# Builds the voter hook driver (drivers/node_voter.tl) into <out>.
# usage: scripts/node-witness/build-voter.sh <tlc> <out bin>   (env as check.sh)
set -eu
TLC=$1; O=$2
S=src-tl
. "$S/node/sources.sh" > /dev/null
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
CERT=${CERT_FILES:-$S/node/vt_cert_none.tl}
"$TLC" build0 $HEAD $CRYPTO $CODEC $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/node/mempool.tl $S/node/voter.tl $S/node/propose.tl $S/node/admok.tl $S/node/pr_lane.tl $S/node/enc_bnd.tl $S/node/pr_hx.tl $S/node/pr_held.tl $CERT $S/node/val_rpc_none.tl $S/net/args.tl $S/drivers/node_voter.tl -o "$O"

