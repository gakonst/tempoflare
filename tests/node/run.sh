#!/bin/sh
# Offline node import checks over the pinned vectors in tests/node/vectors
# (gzip'd fetch.sh / genesis.sh lines; see docs/ARCHITECTURE.md, Node).
# usage: tests/node/run.sh <tlc>        (from the repository root)
# Builds the node drivers with tlc with src-tl/node/sources.sh (the
# CRYPTO_DIR / STORE_DIR / EXEC_DIR / PC_FILES / STATE_FILES / HANDLER_FILES
# seams, defaulting to the in-tree lanes or stubs), runs every driver over
# every vector plus derived negative cases, and compares all summary lines
# with tests/node/expected.txt exactly. UPDATE=1 rewrites expected.txt
# (do that only when a dependency lane changes what is reachable, and review
# the diff). Exits 1 on any difference.
set -eu
TLC=$1
S=src-tl
D=tests/node
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
. "$S/node/sources.sh" > /dev/null
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
V="$S/node/vectors.tl"
SIG="$S/node/sighash.tl $S/node/authhash.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/drivers/node_replay.tl -o "$OUT/replay" > /dev/null
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/drivers/node_canary.tl -o "$OUT/canary" > /dev/null
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/drivers/node_sighash.tl -o "$OUT/sighash" > /dev/null
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/drivers/node_enc2.tl -o "$OUT/enc2" > /dev/null
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/drivers/node_dec_fast.tl -o "$OUT/dec_fast" > /dev/null
"$TLC" build0 $HEAD $CRYPTO $CODEC $V $SIG $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$OUT/import" > /dev/null
# The voter hook driver over the witness state (the validator tests build it
# with STATE_FILES=full): it must compile in this build too.
sh scripts/node-witness/build-voter.sh "$TLC" "$OUT/voter" > /dev/null

# One driver over one vector file: its lines except per-tx sighash/feepay
# lines, each prefixed with the case name.
run() { name=$1; drv=$2; file=$3
  "$OUT/$drv" < "$file" > "$OUT/log" || echo "$drv exited $?" >> "$OUT/log"
  grep -vE '^(sighash|feepay|TXG|x|y|wx|wy) |^LC[BE]$' "$OUT/log" | sed "s|^|$name $drv: |" >> "$OUT/actual"
}
: > "$OUT/actual"
# The two-pass encoder against enc_field at every header boundary (the
# replay driver compares them over every vector block too: enc2=).
run bounds enc2 /dev/null
# dec_field's fast paths against its strict path, over every short leaf.
run leaves dec_fast /dev/null
# The import driver with its gas-limit canary on (an L line, drivers/node_import.tl
# gl_canary): on each vector's first block where a transaction's gas limit
# can exceed the gas the block has left while its gas used fits, the block
# with its gas limit one below what its transactions' gas limits need must be
# refused with tx_gas_limit (evm2 EthBlockExecutor
# validate_transaction_gas_limit) and import as before at exactly that need.
for gz in $D/vectors/*.txt.gz; do
  n=$(basename "$gz" .txt.gz)
  gzip -dc "$gz" > "$OUT/$n.txt"
  { echo L; cat "$OUT/$n.txt"; } > "$OUT/$n.gl.txt"
  run "$n" import "$OUT/$n.gl.txt"
  for d in replay canary sighash; do run "$n" "$d" "$OUT/$n.txt"; done
done
# Gap canary: block 20636960 missing; reorder canary: 20636961 before 20636960.
P=$OUT/presto_t4.txt
awk '/^B /{s=($2==20636960)} !s' "$P" > "$OUT/gap.txt"
awk '/^B /{b=$2} b==20636960{print > "'"$OUT"'/x60"; next} b==20636961{print > "'"$OUT"'/x61"; next} b<20636960{print > "'"$OUT"'/pre"; next} {print > "'"$OUT"'/post"}' "$P"
cat "$OUT/pre" "$OUT/x61" "$OUT/x60" "$OUT/post" > "$OUT/reorder.txt"
run gap import "$OUT/gap.txt"
run reorder import "$OUT/reorder.txt"
# Genesis canaries: one alloc storage value changed, the G timestamp changed.
G=$OUT/presto_genesis.txt
awk '/^S /&&!d{$4="00000000000000000000000000000000000000000000000000000000000000ff"; d=1} {print}' "$G" > "$OUT/genesis_alloc.txt"
awk '/^G /{$3=1} {print}' "$G" > "$OUT/genesis_header.txt"
run genesis_alloc import "$OUT/genesis_alloc.txt"
run genesis_header import "$OUT/genesis_header.txt"
# Virtual-recipient canary: the transfer to a TIP-1022 virtual address at
# 16998108 with its master's AddressRegistry slot cleared must revert
# (VirtualAddressUnregistered), so the block's receipts no longer match.
awk '/^S 0xfdc0/{$4="0000000000000000000000000000000000000000000000000000000000000000"} {print}' "$OUT/presto_tip20_virtual.txt" > "$OUT/virtual_unreg.txt"
run virtual_unreg import "$OUT/virtual_unreg.txt"

# Chain spec schedule (V lines, src-tl/node/forks.sh of presto.json): the
# same schedule as the built-in one imports presto_t4 identically; moving T7
# to genesis must change the header rules (base fee), and a V line for an
# ordinal past T15 stops the driver.
PV="V 1 0
V 2 1770908400
V 3 1770908400
V 4 1771858800
V 5 1773327600
V 6 1774965600
V 7 1777298400
V 8 1779112800
V 9 1781013600
V 10 1782223200
V 11 1783605600
V 12 1785420000
V 13 1786024800
V 14 1787320800
V 15 1789048800
V 16 1791900000
V 17 1793718000"
{ echo "$PV"; cat "$P"; } > "$OUT/spec_same.txt"
{ echo "$PV" | sed 's/^V 11 .*/V 11 0/'; cat "$P"; } > "$OUT/spec_t7.txt"
{ echo "V 20 0"; cat "$P"; } > "$OUT/spec_bad.txt"
run spec_same import "$OUT/spec_same.txt"
run spec_t7 import "$OUT/spec_t7.txt"
run spec_bad import "$OUT/spec_bad.txt"
# A fork scheduled between two blocks of the same second (K line, imp_set_fork):
# T7 at 1779112798, after 20636960 and before 20636961 (both in that second),
# applies to 20636961 even though imp_hf_at last answered for that timestamp.
awk '/^B 20636961 /{print "K 11 1779112798"} {print}' "$P" > "$OUT/fork_mid.txt"
run fork_mid import "$OUT/fork_mid.txt"

# BLOCKHASH: devnet_blockhash is 256 blocks then one whose CREATE stores
# BLOCKHASH(n-1, n-2, n-128, n-256) and that of n-257 and n (zero) in its
# storage, with the block's witness (debug_executionWitness), so its state
# root matches only with the real hashes. Cut to its last 11 blocks, the node
# lacks n-128 and n-256: execution unavailable, not a wrong root.
awk '/^C /{print; next} /^B /{on=($2>=38883)} on' "$OUT/devnet_blockhash.txt" > "$OUT/bh_short.txt"
run bh_short import "$OUT/bh_short.txt"

# Capacity canary: a block whose tx list has more items than the codec pool
# holds is unavailable (cap_full), neither a crash nor a reject.
awk 'function hx(s,  i,v){v=0; for(i=1;i<=length(s);i++) v=v*16+index("0123456789abcdef",substr(s,i,1))-1; return v}
  /^B /&&!b{print; b=1; next}
  /^R /&&b&&!d{h=substr($2,3); hl=3+hx(substr(h,9,4)); hdr=substr(h,7,2*hl); n=4200000;
    t=sprintf("fa%06x",n); pay=hl+4+n+1;
    printf "R 0x%s%06x%s%s", "fa", pay, hdr, t; for(i=0;i<n;i++) printf "80"; print "c0"; d=1}' "$P" > "$OUT/cap_pool.txt"
run cap_pool import "$OUT/cap_pool.txt"


if [ "${UPDATE:-0}" = 1 ]; then
  cp "$OUT/actual" $D/expected.txt
  echo "updated $D/expected.txt ($(wc -l < $D/expected.txt) lines)"
  exit 0
fi
if diff -u $D/expected.txt "$OUT/actual" > "$OUT/diff"; then
  echo "node vectors: ok ($(wc -l < $D/expected.txt) lines match)"
else
  cat "$OUT/diff"
  echo "node vectors: MISMATCH"
  exit 1
fi
