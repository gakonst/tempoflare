#!/bin/sh
# StablecoinDEX (0xdec0) node precompile check: per-call gas, receipts and
# per-tx gas of every DEX transaction on pinned vectors.
# usage: tests/node/pc/dex/run.sh [tlc]        (from the repository root;
#        env as check.sh: CRYPTO_DIR / STORE_DIR / EXEC_DIR)
# - presto_dex.txt.gz: 41 mainnet blocks, each imported on its own
#   (fetch.sh PRE=1 lines): 48734870 48738019 48738088 48738462 48738498
#   (from mw600/mp600b, with W lines) and 36 blocks 47004464..48720827 found
#   with eth_getLogs on 0xdec0: full fills and T5 in-place flips (47381286
#   47849146 47849234), place, placeFlip, cancel, multi-hop swaps.
# - presto_dex_early.txt.gz: the first mainnet DEX blocks, one per path:
#   6455920 (placeFlip creating the pair), 6456275 (swapExactAmountIn),
#   6503951 (withdraw), 8055655 (swapExactAmountOut), 8587446 (cancel),
#   8592873 (createPair), 8593181 (place); quoteSwapExactAmountOut and its
#   PairDoesNotExist revert are in tests/node/vectors/presto_dex_quoteout.
# - tests/node/vectors/moderato_t4 / moderato_t7: place, placeFlip, swaps
#   across T4 (pre-T5 flips, legacy order records, a corrupted-book ghost
#   order), unknown selector 0x4f8f0218.
# Builds the import driver with NP_DEBUG=1 (a copy of node/pc*.tl), then
# compares (1) every "PCG <block> dec0... <selector> <gas> <status>" line
# and (2) the gas of every transaction that calls the DEX (its TXG line)
# and (3) each presto block's executed / gas_ok / receipts_ok with
# expected.txt. Its tx gas values equal the chain's receipts
# (eth_getBlockReceipts): all ten moderato_t4 blocks execute with gas_ok
# and receipts_ok (17505630/31 included), and its per-call gas of internal
# calls equals callTracer's.
# UPDATE=1 rewrites expected.txt. Exits 1 on any difference.
set -eu
TLC=${1:-$PWD/tests/crypto/tlc.sh}
D=tests/node/pc/dex
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
mkdir "$OUT/pc"
cp src-tl/node/pc*.tl "$OUT/pc/"
sed -i 's/^const NP_DEBUG = 0;/const NP_DEBUG = 1;/' "$OUT/pc/pc.tl"
PC_FILES="$(ls "$OUT"/pc/*.tl | tr '\n' ' ')" sh tests/node/pc/build.sh "$OUT/import" "$TLC" > /dev/null
# DEX calls and the TXG line of each transaction that made one.
dex() { awk -v n="$1" '
  /^LCB$/ { skip = 1; next }  /^LCE$/ { skip = 0; next }  skip { next }
  /^PCG / && $3 ~ /^dec0/ { print n, "call", $2, $4, $5, $6; d = 1 }
  /^TXG / { if (d) print n, "tx", $2, $3; d = 0; b = $2 }
  /^blocks=/ { split($0, f, " "); s = ""
    for (i in f) if (f[i] ~ /^(executed|gas_ok|receipts_ok)=/) s = s " " f[i]
    print n, "block", b, s }' ; }
: > "$OUT/actual"
gzip -dc $D/presto_dex.txt.gz | awk -v o="$OUT/b" '$1=="B"{k++} {print > (o k)}'
for f in "$OUT"/b*; do
  "$OUT/import" < "$f" | dex presto >> "$OUT/actual"
done
rm -f "$OUT"/b*
gzip -dc $D/presto_dex_early.txt.gz | awk -v o="$OUT/b" '$1=="B"{k++} {print > (o k)}'
for f in "$OUT"/b*; do
  "$OUT/import" < "$f" | dex presto_early >> "$OUT/actual"
done
for v in moderato_t4 moderato_t7; do
  gzip -dc tests/node/vectors/$v.txt.gz | "$OUT/import" | dex $v >> "$OUT/actual"
done
if [ "${UPDATE:-0}" = 1 ]; then cp "$OUT/actual" $D/expected.txt; echo "updated $D/expected.txt"; fi
if diff $D/expected.txt "$OUT/actual"; then
  echo "dex: $(grep -c ' call ' "$OUT/actual") calls, $(grep -c ' tx ' "$OUT/actual") txs match"
  exit 0
fi
echo "dex: differences above (expected < > actual)"
exit 1

