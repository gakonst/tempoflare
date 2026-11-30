#!/bin/sh
# Hash throughput of the tl crypto library in CPU time, Python-free:
# src-tl/crypto/drivers/hash_bench.tl times each hash with
# CLOCK_PROCESS_CPUTIME_ID and prints hashes/s (32 and 64 bytes) and MiB/s
# (1 KiB and 1 MiB) for keccak256 (ct_keccak_f and x86_jit.tl's generated
# permutation), sha256 (tl0 rounds, x86_jit.tl's plain x86-64 rounds and its
# SHA-NI code, which tl-exec's sha256 precompile shares), sha512, ripemd160
# and blake3, and 12-round blake2f calls/s (tl0 and x86_jit.tl's blake2b
# code).
# usage: tests/crypto/bench.sh [TLC] [MS]   (MS: CPU ms per rate, default 300)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tlc=${1:-$here/tlc.sh}
ms=${2:-300}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$root/src-tl"
"$tlc" build0 rt.tl sys.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/jit_map.tl crypto/x86_jit.tl crypto/keccak_jit.tl crypto/sha256_shani.tl crypto/sha512.tl crypto/ripemd160.tl crypto/blake2f.tl crypto/blake3.tl crypto/drivers/hash_bench.tl x86dec.tl crypto/jit_bound.tl -o "$out/hb" >/dev/null
for a in keccak256 keccak256jit sha256 sha256jit sha256ni sha512 ripemd160 blake3 blake2f blake2fjit; do
  "$out/hb" "$a" "$ms"
done
