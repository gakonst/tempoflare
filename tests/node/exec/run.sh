#!/bin/sh
# Per-block execution check for the non-0x76 blocks of a vector file.
# usage: tests/node/exec/run.sh <import binary (check.sh KEEP=dir)> <vectors> [blocks file]
# Each block runs alone (PRE=1 vectors carry its prestate), so a block's
# line shows exactly whether gas, receipts root and bloom matched mainnet.
# Prints one line per block and a total; exits 1 if any block failed.
set -eu
IMP=$1; V=$2; BL=${3:-tests/node/exec/blocks.txt}
T=$(mktemp -d); ok=0; n=0; bad=0
for b in $(cat "$BL"); do
  awk -v b="$b" '$1=="B"{on=($2==b)} on' "$V" > "$T/v"
  "$IMP" < "$T/v" > "$T/o" || true
  n=$((n+1))
  if grep -q 'gas_ok=1 receipts_ok=1 exec_with_txs=1' "$T/o"; then ok=$((ok+1)); s=match
  elif grep -q ' exec=1' "$T/o"; then s=unavailable
  else s=FAIL; bad=1; fi
  echo "$b $s $(grep -E '^(reject|gas_ok) ' "$T/o" | tr '\n' ' ')"
done
echo "nonaa_blocks=$n matched=$ok"
rm -rf "$T"; exit $bad

