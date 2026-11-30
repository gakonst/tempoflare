#!/bin/sh
# P-256 ECDSA on committed data, no generator: builds the scripts/test.sh
# driver src-tl/tests/crypto_p256.tl and checks frozen/vectors.txt, each line
# with its expected verdict: Wycheproof ecdsa_secp256r1_sha256 (P1363 and
# DER), random 'cryptography' signatures and invalid variants, real Tempo
# P256 approvals (tempo_txs.txt), and EIP-7951 P256VERIFY precompile lines
# (geth_p256Verify.json, eip7951_test_vectors.json, Wycheproof with high s
# valid, edge cases). The JSON files are the published sources of those lines.
# usage: run.sh [TLC]           check every vector
#        run.sh bench [N]       P-256 verifies/s over frozen/bench.txt (100
#                               random low-s signatures, 10 keys), N calls
#                               (2000) x 7 runs, process CPU time; the
#                               compiler is $TLC (tests/crypto/tlc.sh)
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
build() { # out files...
    o=$1
    shift
    for i in 1 2 3 4 5; do
        (cd "$root/src-tl" && "$TLC" build0 "$@" -o "$o") >/dev/null && return 0
        sleep 1
    done
    return 1
}
if [ "${1:-}" = bench ]; then
    TLC=${TLC:-$root/tests/crypto/tlc.sh}
    build "$OUT/bench" rt.tl crypto/sha256.tl crypto/p256.tl crypto/drivers/p256_bench.tl
    { echo "N ${2:-2000}"; cat "$here/frozen/bench.txt"; } | "$OUT/bench"
    exit 0
fi
TLC=${1:-$root/tests/crypto/tlc.sh}
build "$OUT/p256" $(cat "$root/src-tl/tests/crypto_p256.files")
cd "$root"
"$OUT/p256"
