#!/bin/sh
# secp256k1 on committed data, no generator: builds the scripts/test.sh
# drivers src-tl/tests/crypto_secp256k1.tl and crypto_sign.tl and checks
#   frozen/vectors.txt, expected.txt  ecrecover: published, random (coincurve /
#                                     libsecp256k1) and invalid signatures
#   precompile_vectors.txt            the 0x01 precompile input format
#                                     (go-ethereum's ecRecover.json + edges)
#   tempo_txs.txt                     real Tempo transactions' senders
#   frozen/sign_in.txt, sign_exp.txt  RFC 6979 signing (published signatures,
#                                     edge keys and hashes, random cases equal
#                                     to libsecp256k1's sign_recoverable)
#   frozen/rt_in.txt, rt_exp.txt      every signature recovers its key
#   frozen/ifma.txt                   ec_recover_batch on the 8-lane IFMA
#                                     engine (when cpuid has it) equals the
#                                     scalar batch byte for byte: random
#                                     curve x, small u1 / u2, R = kG, results
#                                     at infinity, bad r, s, v (drivers/
#                                     ecrecover_batch_bench.tl cmp), and its
#                                     batches equal one-at-a-time ec_recover
# The recovery vectors run on the tl0 code and on secp256k1_jit.tl's
# generated code, which drivers/secp256k1_jit_check.tl also compares with the
# tl0 routines directly.
# usage: run.sh [TLC]                check every vector
#        run.sh bench [N]            ecrecover/s over frozen/bench.txt (100
#                                    random libsecp256k1 signatures), N calls
#                                    (2000) x 7 runs, process CPU time, on the
#                                    tl0 code and on the generated code; the
#                                    compiler is $TLC (tests/crypto/tlc.sh)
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
    build "$OUT/bench" rt.tl sys.tl crypto/keccak.tl crypto/keccak_f.tl crypto/secp256k1.tl \
        crypto/ecrecover.tl crypto/jit_map.tl crypto/x86_jit.tl crypto/secp256k1_jit.tl \
        crypto/drivers/ecrecover_bench.tl
    "$OUT/bench" "${2:-2000}" < "$here/frozen/bench.txt"
    "$OUT/bench" "${2:-2000}" jit < "$here/frozen/bench.txt"
    exit 0
fi
TLC=${1:-$root/tests/crypto/tlc.sh}
build "$OUT/rec" $(cat "$root/src-tl/tests/crypto_secp256k1.files")
build "$OUT/sign" $(cat "$root/src-tl/tests/crypto_sign.files")
fail=0
(cd "$root" && "$OUT/rec") || fail=1
(cd "$root" && "$OUT/sign") || fail=1
build "$OUT/batch" $(cat "$root/src-tl/tests/crypto_secp256k1_batch.files")
"$OUT/batch" 1 cmp < "$here/frozen/ifma.txt" || fail=1
"$OUT/batch" 1 jit < "$here/frozen/bench.txt" | grep '^check' || fail=1
exit $fail
