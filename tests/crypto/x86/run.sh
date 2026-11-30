#!/bin/sh
# x86_crypto.tl and x86_jit.tl encodings match GNU as on 10700 random
# instances of 107 forms (1400 of x86_crypto.tl's 14, 9300 of x86_jit.tl's
# 93: 20 general-register forms, 13 SHA-extension xmm/cpuid forms, 10
# forms of the AVX-512 keccak code: EVEX xmm0..31, xgetbv, jz, test, and 21
# of the 8-way and padding code: EVEX zmm, gathers, opmask loads and
# stores, k-register forms, bzhi, cmovb, ALU imm, jb/jmp/call, and 10 IFMA
# forms of the secp256k1 engine: vpmadd52luq/huq, vpaddq, vpsubq, vpandq
# {1to8}, vpsrlq, vpsllq, and 12 of its scalar and square root code:
# vpsraq, vporq, vpandq, vpaddq/vpsubq/vporq/vpxorq {1to8}, vptestmq,
# vmovdqa64 zmm{k}, kmovw store, vpternlogq, and 7 of the ChaCha20 and
# Poly1305 kernels: vpbroadcastd/q, vpaddd {1to16}, vpunpck{l,h}{dq,qdq});
# then
# x86_jit.tl's generated blake2b, sha256 and SHA-NI sha256 code runs on
# random inputs against the tl0 code (drivers/x86_jit_rt.tl; SHA-NI only
# when cpuid reports it).
# usage: tests/crypto/x86/run.sh [TLC]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
tlc=${1:-$root/tests/crypto/tlc.sh}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "$root/src-tl"
"$tlc" build0 rt.tl x86.tl crypto/x86_crypto.tl crypto/jit_map.tl crypto/x86_jit.tl crypto/drivers/x86_crypto.tl -o "$out/x" >/dev/null
"$tlc" build0 rt.tl crypto/sha256.tl crypto/blake2f.tl crypto/jit_map.tl crypto/x86_jit.tl crypto/sha256_shani.tl crypto/drivers/x86_jit_rt.tl -o "$out/rt" >/dev/null
"$out/x" > "$out/a.s"
"$out/x" hex > "$out/got.txt"
as --64 -o "$out/a.o" "$out/a.s"
objdump -d --insn-width=16 "$out/a.o" | awk -F'	' '/^ *[0-9a-f]+:	/ { gsub(/ /, "", $2); print $2 }' > "$out/want.txt"
n=$(wc -l < "$out/a.s")
if ! cmp -s "$out/got.txt" "$out/want.txt"; then
  paste -d '|' "$out/a.s" "$out/got.txt" "$out/want.txt" | awk -F'|' '$2 != $3' | head -5
  echo "x86_crypto: FAIL"
  exit 1
fi
echo "x86_crypto: $n encodings match GNU as (mulx adcx adox, AVX-512 IFMA/F zmm forms; x86_jit ALU/mem/shift/imm/bswap/push/pop/dec/jnz rel32 forms; SHA-NI sha256rnds2/msg1/msg2, pshufb pshufd palignr pblendw paddd punpckhqdq movdqa movdqu, cpuid; EVEX xmm vpxorq vpternlogq vprolq vmovdqa64 vmovq, xgetbv, jz rel32, test; EVEX zmm vpxorq vpternlogq vprolq vmovdqa64 vmovdqu64 vmovdqu8 vpgatherqq, kxnorw kmovw kmovq vzeroupper, bzhi cmovb or/sub/cmp imm, jb jmp call rel32, sub; IFMA zmm vpmadd52luq vpmadd52huq vpaddq vpsubq vpandq vpsrlq vpsllq; zmm vpsraq vporq vpandq vpaddq/vpsubq/vporq/vpxorq {1to8} vptestmq vmovdqa64{k} kmovw store vpternlogq; zmm vpbroadcastd vpbroadcastq vpaddd {1to16} vpunpckldq vpunpckhdq vpunpcklqdq vpunpckhqdq)"
"$out/rt"
"$out/rt" z | grep -q '^sha-ni: skipped (no cpu support)$' || { echo "x86_jit: forced no-SHA-NI path failed"; exit 1; }
# the perf map (crypto/jit_map.tl): with TL_PERFMAP=1 each built function's
# line covers its address under its name; without it no map is written
"$tlc" build0 rt.tl crypto/sha256.tl crypto/jit_map.tl crypto/x86_jit.tl crypto/drivers/jit_map_check.tl -o "$out/jm" >/dev/null
TL_PERFMAP=1 "$out/jm" > "$out/jm.txt"
pid=$(head -n 1 "$out/jm.txt")
map=/tmp/perf-$pid.map
[ -f "$map" ] || { echo "jit_map: no $map"; exit 1; }
mv "$map" "$out/jm.map"
tail -n +2 "$out/jm.txt" | awk -v map="$out/jm.map" '
  function hex(s,   i, v) { v = 0; for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1; return v }
  BEGIN { split("jit_blake2b jit_sha256 jit_shani_probe jit_sha256_ni jit_keccak", nm, " "); while ((getline l < map) > 0) { split(l, f, " "); n++; A[n] = hex(f[1]); Z[n] = hex(f[2]); N[n] = f[3] } }
  { want = nm[$1 + 1]; ok = 0; for (i = 1; i <= n; i++) if (N[i] == want && A[i] <= $2 && $2 < A[i] + Z[i] && Z[i] > 16) ok = 1
    if (!ok) { print "jit_map: no line for " want " at " $2; bad = 1 } }
  END { exit bad }' || { cat "$out/jm.map"; exit 1; }
TL_PERFMAP=0 "$out/jm" > "$out/jm0.txt"
pid=$(head -n 1 "$out/jm0.txt")
[ ! -e "/tmp/perf-$pid.map" ] || { rm -f "/tmp/perf-$pid.map"; echo "jit_map: map written with TL_PERFMAP=0"; exit 1; }
echo "jit_map: $(wc -l < "$out/jm.map") perf map lines cover their functions (TL_PERFMAP=1), none without"

