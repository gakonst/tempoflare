#!/bin/sh
# tests/jit_stores: the generated code each @modifies_assumed function runs
# through call2 stores no tl0 global. Builds the drivers (hash.tl: keccak,
# sha256, the CPUID and XGETBV probes, ChaCha20 and Poly1305; secp.tl:
# secp256k1_jit.tl's two pages and its AVX-512 IFMA routines), lets
# check.py decode every page from each call2 entry (a builder whose CPU
# feature is missing, such as AVX-512, writes no page: each summary line
# names the entries it checked), then the canary: three planted stores
# check.py must refuse.
# usage: tests/jit_stores/run.sh [TLC]   (TLC: tlc build0, default seed/tlc)
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$root"
tlc=${1:-$root/seed/tlc}
T=$(mktemp -d "${TMPDIR:-/tmp}/jitst.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
S=src-tl
D=tests/jit_stores
b() { out=$1; shift; TL0C="$tlc" scripts/build0.sh -o "$T/$out" "$@" > "$T/$out.log" 2>&1 || { echo "jit_stores: FAIL: build $out: $(grep -o 'error.*' "$T/$out.log" | head -n 1)"; exit 1; }; }
b hash $S/rt.tl $S/sys.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/crypto/sha256.tl $S/crypto/chacha20poly1305.tl $S/crypto/jit_map.tl $S/crypto/x86_jit.tl $S/crypto/keccak_jit.tl $S/crypto/sha256_shani.tl $S/crypto/chacha_jit.tl $D/hash.tl $S/x86dec.tl $S/crypto/jit_bound.tl $S/crypto/jit_bound_cp.tl
b secp $S/rt.tl $S/sys.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/crypto/secp256k1.tl $S/crypto/ecrecover.tl $S/crypto/jit_map.tl $S/crypto/x86_jit.tl $S/crypto/secp256k1_jit.tl $D/secp.tl
b canary $S/rt.tl $S/sys.tl $S/crypto/jit_map.tl $S/crypto/x86_jit.tl $D/canary.tl
fail=0
for d in hash secp; do
  python3 -B $D/check.py "$T/$d" || fail=1
done
for c in "abs absolute address" "imm not derived" "rip rip-relative store"; do
  set -- $c
  n=$1; shift
  python3 -B $D/check.py "$T/canary" --only "$n" --expect-fail "$*" || fail=1
done
exit $fail
