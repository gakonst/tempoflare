#!/bin/sh
# state_destroy / state_exists / state_has_storage semantics of the node
# state (node/state_store.tl over node/witness.tl): builds and runs
# src-tl/drivers/node_state_destroy.tl, then src-tl/drivers/node_state_cc.tl:
# TIP-1108 config commitments in
# account leaves (roots against alloy-trie's, malformed and pre-T14
# extensions rejected). Then src-tl/drivers/node_state_slots.tl in witness
# mode: a block over 131,072 prestate slots must read, write and revert them
# within a timeout (ss_find's index; a scan of every slot takes about a minute).
# usage: tests/node/state/run.sh <tlc>   (from the repository root)
# Env: CRYPTO_DIR (keccak256), STORE_DIR (tl-store: rlp/mpt/state_root.tl
# for the independent expected root; default src-tl/store).
set -eu
TLC=$1
S=src-tl
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
. "$S/node/sources.sh" > /dev/null
T=${STORE_DIR:-$S/store}
# keccak256 comes with $CRYPTO (main moved store/keccak.tl into crypto/).
REF="$T/mpt.tl $T/state_root.tl"
if [ -f "$T/keccak.tl" ]; then REF="$T/keccak.tl $REF"; fi
HEAD="$S/rt.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl"
# state_store.tl's units (Nonce, StateRoot, ...) are rt.tl's, in HEAD.
bad=0
ST="$S/node/iface.tl $S/node/witness.tl $S/node/state_store.tl $S/node/state_api.tl"
"$TLC" build0 $HEAD $CRYPTO $REF $ST $S/drivers/node_state_destroy.tl -o "$OUT/sd" > /dev/null
"$OUT/sd" < /dev/null || { echo "state_destroy exited $?"; bad=1; }
"$TLC" build0 $HEAD $CRYPTO $REF $ST $S/drivers/node_state_cc.tl -o "$OUT/cc" > /dev/null
"$OUT/cc" < /dev/null || { echo "cc exited $?"; bad=1; }
"$TLC" build0 $HEAD $CRYPTO $REF $S/node/iface.tl $S/node/witness.tl $S/node/state_store.tl $S/node/state_api.tl $S/drivers/node_state_slots.tl -o "$OUT/slots" > /dev/null
timeout 20 "$OUT/slots" < /dev/null || { echo "slots exited $? (124: over the 20 s timeout)"; bad=1; }
exit $bad
