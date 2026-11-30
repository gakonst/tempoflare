#!/bin/sh
# A signed legacy transaction (EIP-155, chain 1337) whose data is BYTES
# zero bytes, built outside cast (one argument cannot carry more than 128
# KiB): the RLP is written here, hashed by cast keccak from stdin and signed
# by cast wallet sign --no-hash. To pathUSD, gas price 40 gwei.
# usage: oversized.sh <private key hex> <nonce> <bytes> [gas]   -> 0x<raw tx>
set -eu
K=$1; N=$2; L=$3; G=${4:-300000}
CHAIN=1337
# minimal big-endian hex of a number (empty for 0)
be() { [ "$1" = 0 ] || printf '%x' "$1" | awk '{ if (length($0) % 2) printf "0"; printf "%s", $0 }'; }
# RLP of a byte string / a list payload, all in hex
str() {
  n=$((${#1} / 2))
  if [ "$n" = 1 ] && [ "$(printf '%d' "0x$1")" -lt 128 ]; then printf '%s' "$1"; return; fi
  if [ "$n" -lt 56 ]; then printf '%02x%s' $((0x80 + n)) "$1"; return; fi
  l=$(be "$n"); printf '%02x%s%s' $((0xb7 + ${#l} / 2)) "$l" "$1"
}
list() {
  n=$((${#1} / 2))
  if [ "$n" -lt 56 ]; then printf '%02x%s' $((0xc0 + n)) "$1"; return; fi
  l=$(be "$n"); printf '%02x%s%s' $((0xf7 + ${#l} / 2)) "$l" "$1"
}
DATA=$(head -c "$L" /dev/zero | od -An -v -tx1 | tr -d ' \n')
F="$(str "$(be "$N")")$(str "$(be 40000000000)")$(str "$(be "$G")")$(str 20c0000000000000000000000000000000000000)$(str '')$(str "$DATA")"
H=$(list "$F$(str "$(be $CHAIN)")$(str '')$(str '')" | xxd -r -p | cast keccak)
S=$(cast wallet sign --no-hash --private-key "$K" "$H" | sed 's/^0x//')
R=$(printf '%s' "$S" | cut -c1-64 | sed 's/^\(00\)*//')
SS=$(printf '%s' "$S" | cut -c65-128 | sed 's/^\(00\)*//')
V=$(printf '%d' "0x$(printf '%s' "$S" | cut -c129-130)")
[ "$V" -ge 27 ] && V=$((V - 27))
printf '0x%s\n' "$(list "$F$(str "$(be $((V + 35 + 2 * CHAIN)))")$(str "$R")$(str "$SS")")"
