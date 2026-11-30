#!/bin/sh
# Differential test of the node TIP-20 precompile (src-tl/node/pc*.tl)
# against examples/tip20.tl run by the tl0 tl-ledger interpreter
# (src-tl/interp.tl + drivers/interp.tl, taken from main).
# usage: tests/node/pc/run.sh [seeds] [ops per seed] [fork]   (env as check.sh)
# src-tl/drivers/node_pc_diff.tl generates each seed's op sequence, runs it
# on the node precompile and prints the same sequence as interpreter
# commands; both outcomes per op (ok / revert NAME) and the state dumps
# (every 100 ops and at the end: balances, allowances, total_supply,
# supply_cap, paused, roles) must agree, and the interpreter's invariants
# must hold. Prints per-op counts and "diffs=N"; exits 1 on any diff.
# Then runs drivers/node_pc_ctx.tl (static / delegate call context).
set -eu
SEEDS=${1:-8}; OPS=${2:-2000}; FORK=${3:-17}   # tl-exec gas.tl TEMPO_x: 17 = T13, 11 = T7 (pre-T8 _transfer)
TLC=${TLC:-$PWD/tests/crypto/tlc.sh}
S=src-tl
CRYPTO_DIR=${CRYPTO_DIR:-src-tl/crypto}
STORE_DIR=${STORE_DIR:-src-tl/store}
EXEC_DIR=${EXEC_DIR:-src-tl/exec}
export CRYPTO_DIR STORE_DIR EXEC_DIR
TD=$(mktemp -d)
mkdir -p $TD/i/drivers
for f in rt.tl u256.tl num.tl lex.tl parse.tl interp.tl drivers/interp.tl drivers/interp_main.tl; do
  cp src-tl/$f $TD/i/$f
done
cp examples/tip20.tl $TD/tip20.tl
(cd $TD/i && "$TLC" build0 rt.tl u256.tl num.tl lex.tl parse.tl interp.tl drivers/interp.tl drivers/interp_main.tl -o $TD/itp > /dev/null)
. "$S/node/sources.sh" > /dev/null
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/drivers/node_pc_diff.tl -o $TD/diff > /dev/null
diffs=0; s=1
while [ $s -le $SEEDS ]; do
  echo "$s $OPS $FORK" | $TD/diff > $TD/o || true
  grep '^I ' $TD/o | cut -c3- > $TD/cmds
  (cat $TD/tip20.tl; printf '\0'; cat $TD/cmds) | $TD/itp > $TD/io
  grep '^N ' $TD/o | cut -c3- | grep -v '^cell\|^end' > $TD/n.out || true
  grep -v '^cell\|^end' $TD/io | awk '{ if ($1 == "ok") print "ok"; else print $1 " " $2 }' > $TD/i.out
  grep -v '^cell\|^end' $TD/io | awk '$NF != "-" { print "invariant " $0 }' > $TD/inv
  awk 'BEGIN{b=0} /^end/{b++; next} /^cell/ && ($2 <= 4 || $2 == 6) {print b " " $0}' $TD/io | sort > $TD/i.cells
  grep '^N ' $TD/o | cut -c3- | awk 'BEGIN{b=0} /^end/{b++; next} /^cell/{print b " " $0}' | sort > $TD/n.cells
  d=0
  if ! cmp -s $TD/n.out $TD/i.out; then
    d=$((d + $(diff $TD/n.out $TD/i.out | grep -c '^<' || true)))
    diff $TD/n.out $TD/i.out | head -6
  fi
  if ! cmp -s $TD/n.cells $TD/i.cells; then
    d=$((d + 1)); diff $TD/n.cells $TD/i.cells | head -6
  fi
  if [ -s $TD/inv ]; then d=$((d + 1)); head -3 $TD/inv; fi
  grep '^S ' $TD/o | cut -c3-
  echo "seed $s ops=$(wc -l < $TD/n.out) dumps=$(grep -c '^end' $TD/io) diffs=$d"
  diffs=$((diffs + d)); s=$((s + 1))
done
echo "fork=$FORK seeds=$SEEDS ops_per_seed=$OPS diffs=$diffs"
# Call context (STATICCALL / DELEGATECALL into a precompile): drivers/node_pc_ctx.tl.
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/drivers/node_pc_ctx.tl -o $TD/ctx > /dev/null
$TD/ctx || diffs=$((diffs + 1))
# The mapping-slot digest cache (handler.tl hd_map, hd_map2) against keccak256
# of each preimage, entries replaced and preimages one word apart: drivers/node_hd_map.tl.
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/drivers/node_hd_map.tl -o $TD/hdm > /dev/null
$TD/hdm || diffs=$((diffs + 1))
# Differential regression vectors through the fee-mode statedump (handler.tl
# and the precompiles here): tests/evm/diffvec_fee.txt (TIP-20 and system
# precompile calls with too little gas, no selector or an unknown one,
# T0/T1/T4) must match
# Tempo's EVM's dump recorded in tests/golden-tl/exec/diffvec_fee.ref.
NODE=$PWD bash tests/evm/diff_fee_build.sh "$PWD/seed/tlc" $TD/sdfee > /dev/null
TL0C=$PWD/seed/tlc sh scripts/build0.sh -o $TD/dcmp $(bash tests/evm/files.sh src-tl/exec/drivers/diff.tl)
vec=$({ $TD/sdfee run < tests/evm/diffvec_fee.txt; echo ====; cat tests/golden-tl/exec/diffvec_fee.ref; } | $TD/dcmp | tail -n 1)
echo "fee vectors: $vec"
case $vec in *" DIFF 0") ;; *) diffs=$((diffs + 1)) ;; esac
rm -rf $TD
[ $diffs -eq 0 ]
