#!/bin/sh
# BLS12-381 (no Python): the vectors run in src-tl/tests/crypto_bls.tl
# (scripts/test.sh, drivers/bls_test.tl): the RFC 9380
# appendix J.9.1 / K.1 vectors (rfc9380_g1.txt), the frozen py_ecc vectors
# of every stage (frozen/<stage>.txt: Fp, tower, curve and codec, pairing,
# hash_to_G1, MinSig, Fr, threshold) and the frozen commonware MinSig
# vectors (frozen/commonware_minsig.txt). This runs the throughput bench
# (bench.sh). Usage: tests/crypto/bls/run.sh [TLC] [nobench]
#
# commonware_minsig.txt: commonware-cryptography 2026.10.0 MinSig vectors
# (the version tempo's Cargo.lock pins), produced by tests/crypto/shim
# ("shim bls 1"; "shim blscheck FILE" re-derives them byte for byte):
# sign/verify of raw messages and of union_unique(namespace, msg) with empty
# and non-empty namespaces, wrong-message / wrong-namespace / corrupted-
# signature rejects, commonware threshold dealing, partial signatures and
# recovery checked under the group key; every point in commonware's
# compressed encoding.
#
# subgroup.txt: points on the curves inside and outside G1 / G2 (generic,
# cofactor-only, small-order and subgroup-plus-small-order points); the
# driver checks each verdict of g1_in_subgroup / g2_in_subgroup, also on a
# projective copy with Z != 1, and against r P == O.
# ctmul.txt: ct_g1_mul / ct_g2_mul on edge and random scalars, frozen from
# the double-and-add-always ladder the windowed GLV / GLS code replaced, and
# both against that ladder on random inputs.
set -e
cd "$(dirname "$0")/../../.."
TLC=${1:-$(pwd)/tests/crypto/tlc.sh}
NOBENCH=${2:-}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
[ "$NOBENCH" = nobench ] || sh tests/crypto/bls/bench.sh "$TLC" quick
