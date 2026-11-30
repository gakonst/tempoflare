#!/bin/sh
# xe's intake front end (src-tl/xe/xe_fe.tl) against the reference path:
# drivers/xe_intake.tl MODE 1 (built with the follower's sources and xe's)
# stages every transaction's eth_sendRawTransaction request in batches of
# 256 and checks each record against the codec's decode, recover_sender and
# tx_direct_secp, af_shape and hd_ft_admit's shape, the decoded fields,
# af_wfin's replay hash and seen slot and rpc_one's answer, then request
# shapes (key orders, whitespace, ids, upper-case hex, other headers,
# malformed and cut requests, pipelining). Transactions, signed by
# drivers/node_load.tl over keys from drivers/node_keys.tl:
#   txgen's tip20 shape (kind 8: hot) and kind 8 with valid_after set (not
#   hot: the kernel takes valid_after 0 only);
#   the other kinds (EIP-1559, protocol, 2D, fresh-key and expiring 0x76,
#   sponsored ones with a fee payer signature, kind 8);
#   kind 8 with a priority fee over the max fee, with a call value, on
#   another chain, paying fees in AlphaUSD, calling a non-TIP-20 (all not
#   hot); a payments mix of transfer and transferWithMemo calls (both hot,
#   kinds XR_K_TRANSFER and XR_K_MEMO), and the same mix paying a TIP-1022
#   virtual recipient (not hot);
#   an EIP-155 legacy transfer (EIP-155's example);
#   tests/node/rpc_front/mix.txt.gz (direct, 2D, keychain V1/V2, P256,
#   WebAuthn and bad-signature 0x76, EIP-1559 ones).
# usage: tests/xe/fe.sh <tlc>   (from the repository root)
# env: XI_BIN (the driver, built from this tree, instead of building it)
set -eu
TLC=$1
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
fail() { echo "xe_fe: FAIL $*"; exit 1; }
src() { for x in "$@"; do printf ' src-tl/%s' "$x"; done; }
C0="rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl"
"$TLC" build0 $(src $C0 sys.tl crypto/ecrecover.tl drivers/node_keys.tl) -o "$OUT/keys" > /dev/null
"$TLC" build0 $(src $C0 drivers/node_load.tl) -o "$OUT/load" > /dev/null
if [ -n "${XI_BIN:-}" ]; then
  cp "$XI_BIN" "$OUT/xi"
else
  DRIVER="src-tl/xe/xe_rec.tl src-tl/xe/xe_sys.tl src-tl/xe/xe_mem.tl src-tl/xe/xe_fe.tl src-tl/drivers/xe_intake.tl" sh scripts/node-follow/build.sh "$TLC" "$OUT/xi" > "$OUT/build.log" 2>&1 || { tail -5 "$OUT/build.log"; fail build; }
fi
"$OUT/keys" 0 64 > "$OUT/keys.txt"
TOK=0x20c0000000000000000000000000000000000001
PATHX=0x20c0000000000000000000000000000000000000
# gen <C line's fields after the chain id> [Z line]
gen() {
  { echo "C $1"; cat "$OUT/keys.txt"; [ -z "${2:-}" ] || echo "$2"; } | "$OUT/load" | grep '^X '
}
T=1795684700
{
  gen "1337 100000000000 300000 $T 512 0 25 0 0 0 0 0 0 $TOK $PATHX 0 0 1"
  gen "1337 100000000000 300000 $T 64 100 25 0 0 0 0 0 0 $TOK $PATHX 0 0 1 5 0 0"
  gen "1337 100000000000 300000 $T 400 1000 25 1 1 1 1 1 1 $TOK $PATHX 0 1 2"
  gen "1337 100000000000 300000 $T 64 2000 25 0 0 0 0 0 0 $TOK $PATHX 0 0 1 0 100000000002 0"
  gen "1337 100000000000 300000 $T 64 3000 25 0 0 0 0 0 0 $TOK $PATHX 0 0 1 0 0 1"
  gen "1338 100000000000 300000 $T 64 4000 25 0 0 0 0 0 0 $TOK $PATHX 0 0 1"
  gen "1337 100000000000 300000 $T 64 5000 25 0 0 0 0 0 0 $TOK $TOK 0 0 1"
  gen "1337 100000000000 300000 $T 64 6000 25 0 0 0 0 0 0 0x00000000000000000000000000000000000000aa $PATHX 0 0 1"
  gen "1337 100000000000 300000 $T 128 7000 25 0 0 0 0 0 0 $TOK $PATHX 0 0 1" "Z 7 1 1 0 0 0 0"
  gen "1337 100000000000 300000 $T 64 8000 25 0 0 0 0 0 0 $TOK $PATHX 0 0 1" "$(printf 'Z 3 1 1 0 0 100 0\nM 12345678fdfdfdfdfdfdfdfdfdfd000000000001')"
  echo "legacy 0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
  gzip -dc tests/node/rpc_front/mix.txt.gz | grep -v '^BATCH'
} > "$OUT/in.txt"
n=$(wc -l < "$OUT/in.txt")
"$OUT/xi" "$n" 1 1 1337 < "$OUT/in.txt" > "$OUT/out.txt" 2>&1 || { grep FAIL "$OUT/out.txt" | head -20; tail -1 "$OUT/out.txt"; fail "check (exit $?)"; }
line=$(grep '^xe_fe check ' "$OUT/out.txt") || fail "no summary"
echo "$line"
get() { echo "$line" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
[ "$(get fail)" = 0 ] || fail "mismatches"
[ "$(get n)" = "$n" ] || fail "read $(get n) of $n transactions"
# every kind 8 of the first run and the mixed run's share are hot; none of the mutations
[ "$(get hot)" -ge 512 ] || fail "hot $(get hot) < 512"
[ "$(get notmine)" = 0 ] || fail "not mine $(get notmine)"
[ "$(get shapes)" -ge 20 ] || fail "shapes $(get shapes)"
[ "$(get memo)" -ge 16 ] || fail "memo $(get memo) < 16"
echo "xe_fe: ok"
