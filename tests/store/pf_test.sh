#!/bin/sh
# The compact page format prototype (src-tl/store/pages.tl, docs/STORAGE.md
# 3.1): pf_test's property tests over several seeds (random sorted runs ->
# FS/FA/FP pages -> decode equality at page sizes 512, 4096 and 32768,
# one-entry pages, max-length values, a full page refusing exactly what does
# not fit, index and in-page lookups, trie builder root vs mpt.tl and the
# verifier over TP pages), its canaries (a wrong shared-prefix length, a
# flipped byte, a short end, a flipped stored hash, each caught).
# Usage: sh tests/store/pf_test.sh [SEEDS] [ROUNDS]
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
SEEDS=${1:-4}
ROUNDS=${2:-3}
T=${TMPDIR:-/tmp}/tl-store-pf.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
BASE="src-tl/units.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/lines.tl"
"$TLC" build0 $BASE $S/kv_rng.tl $S/pages.tl $S/drivers/pf_test.tl -o "$T/pf_test" >/dev/null || { echo "pf_test build FAILED"; exit 1; }
run() { i=0; while :; do "$@" && return 0; rc=$?; { [ $rc -ne 126 ] || [ $i -ge 5 ]; } && return $rc; i=$((i+1)); sleep 0.2; done; }
num() { printf '%s\n' "$2" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
fail=0
s=1
while [ $s -le $SEEDS ]; do
    out=$(run "$T/pf_test" $s $ROUNDS); rc=$?
    last=$(echo "$out" | tail -n 1)
    echo "$last"
    c=$(num canaries "$last")
    [ $rc -eq 0 ] && [ "$(num fail "$last")" = 0 ] && [ "${c:-0}" -gt 0 ] || { echo "pf_test FAIL seed $s rc=$rc"; echo "$out" | head -5; fail=1; }
    s=$((s+1))
done
[ $fail -eq 0 ] && echo "pf_test PASS"
exit $fail
