#!/bin/sh
# BLS12-381 / EIP-2537 throughput on process CPU time (no Python): builds
# src-tl/crypto/drivers/bls_bench.tl (with SHA-256 on the generated code of
# x86_jit.tl / sha256_shani.tl, as the node) and runs it. Usage:
# tests/crypto/bls/bench.sh [TLC] [quick]
set -e
cd "$(dirname "$0")/../../.."
TLC=${1:-$(pwd)/tests/crypto/tlc.sh}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
S=src-tl/crypto
$TLC build0 src-tl/rt.tl $S/sha256.tl $S/bls12381_consts.tl $S/bls12381_h2c_consts.tl \
  $S/bls12381_fp.tl $S/bls12381_fpmul.tl $S/jit_map.tl $S/bls12381_jit.tl $S/bls12381_tower.tl $S/bls12381_curve.tl $S/bls12381_codec.tl \
  $S/bls12381_pairing.tl $S/bls12381_h2c.tl $S/bls12381_fr.tl $S/bls12381_h2c_g2_consts.tl \
  $S/bls12381_h2c_g2.tl $S/bls12381_eip2537.tl $S/x86_jit.tl $S/sha256_shani.tl \
  $S/drivers/bls_bench.tl -o "$OUT/bls_bench" >/dev/null
"$OUT/bls_bench" ${2:-}
