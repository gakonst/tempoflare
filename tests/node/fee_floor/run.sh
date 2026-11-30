#!/bin/sh
# The RPC pool's minimum fee cap (node/rpc_pool.tl PL_FEE_FLOOR, tempo's
# TEMPO_T7_BASE_FEE_FLOOR, the reference pool's minimum fee cap): a
# transaction whose max fee is below 600,000,000 (no block's base fee is
# lower, node/import.tl T7_FEE_FLOOR) is refused with "fee cap less than
# base fee", as the reference refuses it; one at the floor or above is
# admitted. Checked through drivers/engine_admit.tl's pl_admit (as
# tests/node/adm_fast) on the slow and the fast path (TL_ADM_FAST=0 and 1),
# for txgen's tip20 shape (kind 8, xe's hot shape), a protocol-nonce 0x76
# transfer (kind 1) and an EIP-1559 one (kind 0).
# usage: tests/node/fee_floor/run.sh <tlc>   (from the repository root)
# env: ADMIT_BIN (the driver, built from this tree, instead of building it)
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
fail() { echo "fee_floor: FAIL $*"; exit 1; }
src() { for x in "$@"; do printf ' src-tl/%s' "$x"; done; }
C0="rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl"
"$TLC" build0 $(src $C0 sys.tl crypto/ecrecover.tl drivers/node_keys.tl) -o "$OUT/keys" > /dev/null
"$TLC" build0 $(src $C0 drivers/node_load.tl) -o "$OUT/load" > /dev/null
if [ -n "${ADMIT_BIN:-}" ]; then
  cp "$ADMIT_BIN" "$OUT/admit"
else
  DRIVER=src-tl/drivers/engine_admit.tl sh scripts/node-witness/build-valrpc.sh "$TLC" "$OUT/admit" > "$OUT/build.log" 2>&1 || { tail -5 "$OUT/build.log"; fail build; }
fi
TS=1700000000
gzip -dc tests/node/val_full/genesis.json.gz > "$OUT/genesis.json"
sh src-tl/node/genesis.sh "$OUT/genesis.json" - | awk -v ts=$TS '$1 == "E" { $3 = ts } { print }' > "$OUT/genesis.v"
"$OUT/keys" 0 40 > "$OUT/keys.all"
addr() { sed -n "$1p" "$OUT/keys.all" | awk '{ print $3 }'; }
for i in $(seq 1 32); do echo "F $(addr "$i")"; done > "$OUT/fund"
ALPHA=0x20c0000000000000000000000000000000000001
PATHX=0x20c0000000000000000000000000000000000000
: > "$OUT/x"; : > "$OUT/want"
NX=0
# one transaction from sender i (alloc nonce 1; node_load takes at least two
# K lines, so i's twice): gen <i> <kind> <max fee>
gen() {
  w=$(echo "0 0 0 0 0 0 0 0 0" | awk -v k="$2" '{ $(k + 1) = 1; print }')
  set -- "$1" "$2" "$3" $w
  { echo "C 1337 $3 300000 $TS 1 $NX 25 $4 $5 $6 $7 $8 $9 $ALPHA $PATHX ${10} ${11} ${12} 0 0 0"
    for _ in 1 2; do sed -n "$1p" "$OUT/keys.all" | awk '{ $4 = 1; print }'; done; } | "$OUT/load" | grep '^X ' >> "$OUT/x"
  if [ "$3" -lt 600000000 ]; then echo "$NX refused $3" >> "$OUT/want"; else echo "$NX admitted $3" >> "$OUT/want"; fi
  NX=$((NX + 1))
}
s=1
for kind in 8 1 0; do
  for mf in 0 1 599999999 600000000 100000000000; do gen $s $kind $mf; s=$((s + 1)); done
done
cat "$OUT/genesis.v" "$OUT/fund" "$OUT/x" > "$OUT/in"
for fast in 0 1; do
  TL_ADM_FAST=$fast "$OUT/admit" "$NX" 1 2 < "$OUT/in" > "$OUT/r$fast.log" 2>&1 || { tail -3 "$OUT/r$fast.log"; fail "TL_ADM_FAST=$fast: the driver exited"; }
  grep -a '^D ' "$OUT/r$fast.log" > "$OUT/d$fast" || :
  [ "$(wc -l < "$OUT/d$fast")" = "$NX" ] || fail "TL_ADM_FAST=$fast: $(wc -l < "$OUT/d$fast") of $NX verdicts"
  while read -r i what mf; do
    l=$(awk -v i="$i" '$2 == i' "$OUT/d$fast")
    case $what in
      refused) echo "$l" | grep -q "fee cap less than base fee: max_fee_per_gas $mf, base_fee 600000000" ||
                 fail "TL_ADM_FAST=$fast: tx $i (max fee $mf) not refused under the fee floor: $l" ;;
      admitted) echo "$l" | grep -q "^D $i 0 " || fail "TL_ADM_FAST=$fast: tx $i (max fee $mf) not admitted: $l" ;;
    esac
  done < "$OUT/want"
done
echo "fee_floor: ok: $NX transactions, the fee floor refused $(grep -c refused "$OUT/want") and admitted $(grep -c admitted "$OUT/want"), fast path on and off"
