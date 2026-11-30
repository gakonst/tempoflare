#!/bin/sh
# ConfigurableAccount precompile (src-tl/node/pc_ca.tl, 0xAACC00..) over
# reference-derived vectors: tests/node/ca/vectors.txt run through
# src-tl/drivers/node_pc_ca.tl must print tests/node/ca/expected.txt. The
# expected gas, revert data, logs, code and commitments were worked out from
# tempoxyz/tempo crates/precompiles/src/configurable_account/mod.rs,
# storage/evm.rs set_config_commitment and crates/primitives/src/transaction/
# configurable_account/mod.rs (no chain has 0xAACC traffic before T14). The
# same script covers the T14 keychain parts beside it: AccountKeychain
# ConfigurableAccount delegate grants and call-scope rows already in storage
# (account_keychain/mod.rs, storage/types/{set,vec}.rs) and SignatureVerifier
# verifyKeychain with a configurable delegate (signature_verifier/mod.rs),
# and whole 0x76 transactions through the handler (J lines): keychain
# signatures by configurable delegates, ConfigurableAccount key types and
# quorum-signed key authorizations (evm/src/handler.rs,
# handler/configurable_account/mod.rs), checked against the gas the
# reference adds over a primitive key or grant of the same shape.
# usage: tests/node/ca/run.sh <tlc>   (from the repository root)
set -eu
TLC=$1
S=src-tl
D=tests/node/ca
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
unset STATE_FILES
. "$S/node/sources.sh" > /dev/null
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/drivers/node_pc_ca.tl -o "$OUT/ca" > /dev/null
"$OUT/ca" < $D/vectors.txt > "$OUT/got" || echo "driver exited $?" >> "$OUT/got"
if [ "${UPDATE:-}" = 1 ]; then cp "$OUT/got" $D/expected.txt; fi
n=$(grep -c '^[RLENXTSG] ' $D/expected.txt || true)
if cmp -s "$OUT/got" $D/expected.txt; then
  echo "ca checks=$n diffs=0"
else
  diff $D/expected.txt "$OUT/got" | head -20
  echo "ca checks=$n diffs=$(diff $D/expected.txt "$OUT/got" | grep -c '^[<>]')"
  exit 1
fi
