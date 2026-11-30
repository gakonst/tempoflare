#!/bin/sh
# Keyed tables (drivers/node_keyed.tl over node/hex.tl and node/mempool.tl):
# SipHash-1-3 vectors, and a clustered input that chains a fixed-hash
# table quadratically (20,000 keys: 199,990,000 probe steps) but leaves the
# mempool's keyed table flat, for the random key and for two fixed keys (one
# process, three rounds).
# usage: tests/node/keyed/run.sh <tlc>   (from the repository root)
set -eu
TLC=$1
S=src-tl
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
. "$S/node/sources.sh" > /dev/null
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $CODEC $S/node/mempool.tl $S/drivers/node_keyed.tl -o "$OUT/k" > /dev/null
"$OUT/k" > "$OUT/o" || { cat "$OUT/o"; echo "keyed: FAIL"; exit 1; }
cat "$OUT/o"
n=$(grep -c '^keyed keys/old/keyed/found/bad 20000 199990000 [0-9]* 20000 0$' "$OUT/o" || :)
[ "$n" = 3 ] || { echo "keyed: FAIL (rounds)"; exit 1; }
echo "keyed: ok"
