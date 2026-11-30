#!/bin/sh
# WebAuthn on committed data, no generator: builds the scripts/test.sh driver
# src-tl/tests/crypto_webauthn.tl and checks frozen/vectors.txt, each line
# with its expected verdict: serde_json clientDataJSON rules,
# authenticatorData flags, random end-to-end signatures, real Tempo WebAuthn
# approvals (tempo_txs.txt). Then the frozen tempo-agreed clientDataJSON
# corpus (frozen/corpus.txt).
# usage: run.sh [TLC]
set -e
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
TLC=${1:-$root/tests/crypto/tlc.sh}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
s="$root/src-tl"
build() { # out files...
    o=$1
    shift
    for i in 1 2 3 4 5; do
        (cd "$s" && "$TLC" build0 "$@" -o "$o") >/dev/null && return 0
        sleep 1
    done
    return 1
}
build "$OUT/wv" $(cat "$s/tests/crypto_webauthn.files")
(cd "$root" && "$OUT/wv")
# Frozen differential corpus: frozen/corpus.txt holds webauthn_fuzz.tl's
# clientDataJSON mutations as D lines whose verdicts tempo's own
# verify_webauthn_data_internal agreed with (tests/crypto/shim: shim webauthn
# frozen/corpus.txt). Check the generator still reproduces it, then judge it.
printf 'fn main() -> u64 { return p256_drv_main(); }\n' > "$OUT/main.tl"
build "$OUT/p256" rt.tl crypto/sha256.tl crypto/p256.tl crypto/webauthn.tl crypto/drivers/p256.tl "$OUT/main.tl"
build "$OUT/wf" rt.tl crypto/sha256.tl crypto/p256.tl crypto/webauthn.tl crypto/drivers/webauthn_fuzz.tl
n=$(grep -c '^D' "$here/frozen/corpus.txt")
# seed 1500: the corpus was made with arguments "1500 1", which the old
# argv parse read as seed 1500 (the "1" over the first argument's digits)
echo "$n 1500" | "$OUT/wf" > "$OUT/corpus.txt"
if ! cmp -s "$OUT/corpus.txt" "$here/frozen/corpus.txt"; then
    echo "webauthn frozen: webauthn_fuzz no longer reproduces frozen/corpus.txt (generator or verdict changed)"
    exit 1
fi
if ! "$OUT/p256" < "$here/frozen/corpus.txt" > "$OUT/fgot.txt"; then
    sed 's/^p256:/webauthn frozen:/' "$OUT/fgot.txt" | tail -21
    exit 1
fi
sed 's/^p256:/webauthn frozen (tempo-agreed corpus):/' "$OUT/fgot.txt"
