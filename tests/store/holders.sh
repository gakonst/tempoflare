#!/bin/sh
# scripts/storage/holders.py, which load.sh's and buildbench.sh's
# WORKLOAD=cold draw recipients through: its keccak against the empty-input
# vector, its fast holder derivation against txgen's own vector (holder
# 10,000 of the test mnemonic, txgen-core accounts.rs), and its count and
# check on a dump laid out as tempo's generate-state-bloat writes one (four
# tokens, chunks of 64 holders, totalSupply first, the nonce ring last): the
# right signable count passes, a smaller one (BIP-32 holders taken for fast
# ones), a wrong mnemonic, no holder past signable and a truncated dump are
# refused. Needs python3.
# Usage: sh tests/store/holders.sh
set -u
cd "$(dirname "$0")/../.."
command -v python3 > /dev/null || { echo "store holders SKIP (no python3)"; exit 0; }
if python3 -I scripts/storage/holders.py --selftest > /dev/null; then
  echo "store holders ok"
else
  echo "store holders FAILED"; exit 1
fi
