#!/bin/sh
# Differential vectors for the node precompile paths TIP20Factory
# createToken, TIP-20 role writes, FeeAMM burn / rebalanceSwap and
# distributeFees (src-tl/node/pc_sys.tl, pc_tip20.tl, pc_fee.tl): single
# mainnet (presto.txt.gz) and moderato (moderato.txt.gz) blocks whose txs
# hit those paths, as fetch.sh PRE=1 lines (prestate) plus fetch_state.sh
# H/X/Y/Z lines (the prestateTracer post-state of each account and slot the
# block wrote). No eth_getProof witness: these blocks are past the RPC's
# proof window, so the post-state lines stand in for the state root.
# usage: tests/node/paths/run.sh <tlc>    (repo root; env as tests/node/run.sh)
# Each block runs alone through the import driver and must execute with
# gas, receipts root and bloom matching and no unavailable step; its write
# set (state_store.tl x/y lines) must equal the X/Y lines: every Y slot's
# value, no other changed slot (EIP-2935 history writes aside: traces do not
# show system calls), and each X account's nonce and balance (and code hash
# for empty and 0xef code). Prints one line per block and
# "paths blocks=<n> pass=<p> fail=<f>"; exits 1 on any failure.
set -eu
TLC=$1
S=src-tl
D=tests/node/paths
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
. "$S/node/sources.sh" > /dev/null
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$OUT/import" > /dev/null
n=0; pass=0; fail=0
for gz in $D/presto.txt.gz $D/moderato.txt.gz; do
  gzip -dc "$gz" > "$OUT/all.txt"
  C=$(awk 'NR == 1 && $1 == "C"' "$OUT/all.txt")
  for b in $(awk '$1 == "B" { print $2 }' "$OUT/all.txt"); do
    { [ -n "$C" ] && echo "$C"; awk -v B=$b '$1 == "B" { p = ($2 == B) } p' "$OUT/all.txt"; } > "$OUT/blk.txt"
    "$OUT/import" < "$OUT/blk.txt" > "$OUT/log" || true
    res=$(awk -v B=$b -f $S/node/writeset.awk "$OUT/blk.txt" "$OUT/log")
    n=$((n + 1))
    case "$res" in ok*) pass=$((pass + 1));; *) fail=$((fail + 1));; esac
    set -- $res
    echo "$1 $(basename $gz .txt.gz) $b slots=$2 accounts=$3 bad=$4 rejects=$5 unavailable=$6"
  done
done
echo "paths blocks=$n pass=$pass fail=$fail"
[ $fail -eq 0 ]

