#!/bin/sh
# Builds the P-384 / SHA-384 test driver and runs it on p384_vectors.txt,
# then the differential test of the engine (vectors, their mutations,
# crafted signatures, the cache: every path must agree) against frozen
# verdicts: P384_DIFF, the case count, valid count and FNV-1a digest of the
# verdicts in order, which the former 32-bit reference implementation
# (drivers/p384_ref32.tl, deleted) agreed with case for case; with the
# generated field kernels (after checking them against the tl0 bodies) and
# without them (diff0); exits nonzero on any mismatch. Then times one verify without the cache: bench (a repeated
# key, through its split table) and bench1 (a key's first verification).
# usage: tests/node/pc/p384.sh [tlc]   (from the repository root)
set -eu
TLC=${1:-${TLC:-$PWD/tests/crypto/tlc.sh}}
S=src-tl
O=${TMPDIR:-/tmp}/p384t.$$
trap 'rm -f "$O"' EXIT
P384_DIFF="cases=6755 valid=926 .* dig=14820731529177838844$"
"$TLC" build0 $S/rt.tl $S/lib/mem.tl $S/lib/layout.tl $S/sys.tl $S/crypto/jit_map.tl $S/crypto/x86_jit.tl $S/node/pc_p384.tl $S/node/pc_p384_jit.tl $S/drivers/node_pc_p384.tl -o "$O"
"$O" < tests/node/pc/p384_vectors.txt
for m in diff diff0; do
  out=$("$O" $m < tests/node/pc/p384_vectors.txt)
  echo "$out"
  echo "$out" | tail -n 1 | grep -q "$P384_DIFF" || { echo "p384 $m: verdicts differ from the frozen ones"; exit 1; }
done
N=${P384_BENCH:-50}
for m in bench bench1; do
  t0=$(date +%s%N)
  "$O" $m "$N" < tests/node/pc/p384_vectors.txt > /dev/null
  t1=$(date +%s%N)
  echo "p384 $m verifies=$N us_per_verify=$(( (t1 - t0) / 1000 / N ))"
done
