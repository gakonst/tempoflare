#!/bin/sh
# Funds more mnemonic accounts in a generate-localnet genesis, for load with
# many senders (scripts/mixnet/load.sh ACCOUNTS, FIRST): generate-localnet
# funds only its --accounts (genesis.sh ACCOUNTS, default 10). Each account
# FIRST..FIRST+COUNT-1 of MNEMONIC gets, in every TIP-20 token of the
# genesis (0x20c0..00 to 0x20c0..03) where it holds nothing yet, the
# balance generate-localnet gives its own accounts (2^64 - 1; the balances
# mapping is slot 9), and the token's total supply (slot 8) grows by the
# same. Only the alloc changes: the extraData (the DKG outcome), the keys
# and the slot directories stay valid; the genesis hash changes with the
# state root, so fund a localnet before any node starts on it.
# Rewrites <localnet dir>/genesis.json in place.
# usage: scripts/mixnet/fund.sh <localnet dir> [first, default 0] [count, default 1000]
# env: MNEMONIC (default the localnet's "test test ... junk")
set -eu
L=${1:?usage: fund.sh <localnet dir> [first] [count]}; FIRST=${2:-0}; N=${3:-1000}
G=$L/genesis.json
MNEMONIC=${MNEMONIC:-test test test test test test test test test test test junk}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
i=$FIRST
while [ "$i" -lt $((FIRST + N)) ]; do
  cast index address "$(cast wallet address --mnemonic "$MNEMONIC" --mnemonic-index "$i")" 9
  i=$((i + 1))
done | tr A-F a-f > "$T/keys"
BAL=0x000000000000000000000000000000000000000000000000ffffffffffffffff
SUP=0x0000000000000000000000000000000000000000000000000000000000000008
cp "$G" "$T/g.json"
for t in 0 1 2 3; do
  tk=0x20c000000000000000000000000000000000000$t
  k=$(jq -r --arg t "$tk" '.alloc | keys[] | select(ascii_downcase == $t)' "$T/g.json")
  [ -n "$k" ] || continue
  jq -r --arg k "$k" '.alloc[$k].storage // {} | keys[] | ascii_downcase' "$T/g.json" | sort > "$T/have"
  sort -u "$T/keys" | comm -23 - "$T/have" > "$T/new"
  n=$(wc -l < "$T/new")
  s=$(jq -r --arg k "$k" --arg s "$SUP" '.alloc[$k].storage[$s] // "0x0"' "$T/g.json" | sed 's/^0x//' | tr a-f A-F)
  # s + n * (2^64 - 1) on 4-digit hex limbs (awk's numbers hold 53 bits)
  ns=$(awk -v s="$s" -v n="$n" 'BEGIN { H = "0123456789ABCDEF"; while (length(s) < 64) s = "0" s
    m = "FFFFFFFFFFFFFFFF"; while (length(m) < 64) m = "0" m; c = 0; o = ""
    for (i = 61; i >= 1; i -= 4) { v = c + h(substr(s, i, 4)) + n * h(substr(m, i, 4)); c = int(v / 65536); v -= c * 65536; o = sprintf("%04x", v) o }
    print "0x" o }
    function h(x,  j, r) { r = 0; for (j = 1; j <= length(x); j++) r = r * 16 + index(H, substr(x, j, 1)) - 1; return r }')
  jq -R . "$T/new" | jq -s . > "$T/new.json"
  jq --arg k "$k" --arg s "$SUP" --arg ns "$ns" --arg b "$BAL" --slurpfile nw "$T/new.json" \
    '.alloc[$k].storage = ((.alloc[$k].storage // {}) + ([$nw[0][] | {key: ., value: $b}] | from_entries)) | .alloc[$k].storage[$s] = $ns' \
    "$T/g.json" > "$T/g2.json"
  mv "$T/g2.json" "$T/g.json"
  echo "fund.sh: $tk +$n accounts, supply $ns"
done
mv "$T/g.json" "$G"
