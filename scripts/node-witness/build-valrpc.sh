#!/bin/sh
# Builds the validator JSON-RPC driver (drivers/node_valrpc.tl): the voter
# hooks and the block builder (node/voter.tl, node/propose.tl, node/mempool.tl)
# over the full state, with the follower's JSON-RPC (node/rpc*.tl) joined by
# node/val_rpc.tl, as scripts/node-devnet/build-validator.sh links them.
# DRIVER selects another driver over the same production validator sources.
# usage: scripts/node-witness/build-valrpc.sh <tlc> <out bin>   (env as check.sh)
set -eu
TLC=$1; O=$2
S=src-tl
export STATE_FILES=full
. "$S/node/sources.sh" > /dev/null
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
. "$S/node/rpc_files.sh"
RPC="$RPC_FILES $S/node/rpc_trace_none.tl $S/node/vr_hold.tl $S/node/val_rpc.tl $S/node/val_harness.tl $S/crypto/secp256k1_sign.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/node/mempool.tl $S/node/voter.tl $S/node/propose.tl $S/node/admok.tl $S/node/pr_lane.tl $S/node/enc_bnd.tl $S/node/pr_hx.tl $S/node/pr_held.tl $S/node/vt_cert_none.tl $S/node/follow.tl $RPC $S/net/args.tl ${DRIVER:-$S/drivers/node_valrpc.tl} -o "$O"
