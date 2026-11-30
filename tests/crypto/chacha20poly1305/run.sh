#!/bin/sh
# ChaCha20-Poly1305 (RFC 8439) vectors for src-tl/crypto/chacha20poly1305.tl:
# the RFC's section 2 and appendix A vectors, Wycheproof (96-bit nonces) and
# frozen random seals, tampered opens, ChaCha20 and Poly1305 checked by
# 'cryptography' (frozen/random.txt.gz); then the same vectors on
# crypto/chacha_jit.tl's generated ChaCha20 and Poly1305, and seals and opens
# of every length 0..1100 and 150 sampled lengths up to 70,000 there against
# the tl0 rounds, in four variants (all generated, no 16-block ChaCha20,
# scalar Poly1305 only, Poly1305 alone generated).
# usage: tests/crypto/chacha20poly1305/run.sh [TLC]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
tlc=${1:-$root/tests/crypto/tlc.sh}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$root/src-tl"
# vec FILE: a vector file, gunzipped when it ends in .gz
vec() { case $1 in *.gz) gzip -dc "$1" ;; *) cat "$1" ;; esac; }
# the same vectors on crypto/chacha_jit.tl's generated ChaCha20 and Poly1305
# (each page checked at setup: crypto/jit_bound_cp.tl over jit_bound.tl,
# which needs keccak.tl's consts)
"$tlc" build0 rt.tl crypto/keccak.tl crypto/keccak_f.tl crypto/chacha20poly1305.tl crypto/jit_map.tl crypto/x86_jit.tl crypto/chacha_jit.tl \
  crypto/drivers/vecfile.tl crypto/drivers/chacha20poly1305.tl crypto/drivers/chacha20poly1305_jit.tl \
  x86dec.tl crypto/jit_bound.tl crypto/jit_bound_cp.tl -o "$out/cpj" >/dev/null
fail=0
for b in cpj; do
for f in "$here/rfc8439.txt" "$here/wycheproof.txt" "$here/frozen/random.txt.gz"; do
  r=$(vec "$f" | "$out/$b") || { printf '%s\n' "$r" | head -5; echo "chacha20poly1305: FAIL on $(basename "$f") ($b)"; fail=1; continue; }
  printf '%s (%s, %s)\n' "$r" "$(basename "$f")" "$b"
done
done
# seals and opens of every length 0..1100 and the sampled ones to 70,000
# agree with the tl0 rounds
"$out/cpj" x || fail=1
[ $fail = 0 ] || exit 1
