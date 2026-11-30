#!/bin/sh
# tvx intrinsics' planted miscompiles: each edit puts a wrong constant,
# shift, condition or register order into tl0c's lowering of a constant
# division, the divisibility test, a syscall, write, mprotect, call2 or the
# volatile register saves; a tvx built from the edited copy must FAIL the
# named function of tests/tvx/intr.tl, which the unedited tvx validates
# (tests/tvx/run.sh).
#   TL0C=path/to/tlc sh tests/tvx/intr_mut.sh
set -u
cd "$(dirname "$0")/../.."
ROOT=$(pwd -P)
TL0C=${TL0C:-$ROOT/seed/tlc}
T=$(mktemp -d "${TMPDIR:-/tmp}/tvxmut.XXXXXX")
trap 'rm -rf "$T"' EXIT
pass=0; fail=0
# mut NAME FILE FUNCTION PERL-EDIT
mut() {
    rm -rf "$T/s"; cp -r src-tl "$T/s"
    perl -0pi -e "$4" "$T/s/$2"
    if cmp -s "src-tl/$2" "$T/s/$2"; then echo "FAIL intr_mut/$1: the edit did not apply"; fail=$((fail + 1)); return; fi
    (cd "$T/s" && for f in $(cat tvx/tvx.files); do cat "$f"; printf '\n\034'; done) | "$TL0C" build0 > "$T/tvx" 2> "$T/err"
    if [ ! -s "$T/tvx" ] || [ -s "$T/err" ]; then echo "FAIL intr_mut/$1: tvx does not build: $(head -c 200 "$T/err")"; fail=$((fail + 1)); return; fi
    chmod +x "$T/tvx"
    { cat tests/tvx/intr.tl; printf '\n\034'; } | "$T/tvx" - > "$T/out" 2>&1
    if grep -q "^tvx: $3 FAIL" "$T/out"; then pass=$((pass + 1)); echo "PASS intr_mut/$1: $(grep -m 1 "^tvx: $3 FAIL" "$T/out" | cut -c6-160)"
    else fail=$((fail + 1)); echo "FAIL intr_mut/$1: $3 survives: $(grep -m 1 "^tvx: $3 " "$T/out")"; fi
}
mut magic-m-slow tl0c/gen.tl dv7 's/    m = m \+ 1;\n    \/\/ mov rcx, rax; mov rax, m; mul rcx/    m = wadd(m, 2);\n    \/\/ mov rcx, rax; mov rax, m; mul rcx/'
mut magic-m-fast tl0c/gen.tl rm10 's/    m = m \+ 1;\n    \/\/ mov rcx, rax; mov rax, m; mul rcx/    m = wadd(m, 2);\n    \/\/ mov rcx, rax; mov rax, m; mul rcx/'
mut magic-shift tl0c/gen.tl dv3 's/(\/\/ shr rax, l - 1\n    asm_b3\(0x48, 0xc1, 0xe8\);\n    asm_byte\()l - 1\)/$1l)/'
mut magic-rem tl0c/gen.tl rmbig 's/            asm_mov_imm\(RDX, d\);/            asm_mov_imm(RDX, d + 1);/'
mut divtest-lim tl0c/gen.tl dz6 's/let lim = T0_NOB \/ d;/let lim = T0_NOB \/ d + 1;/'
mut divtest-cc tl0c/gen.tl nz7 's/        cc = ASM_CC_A;\n    \}\n    asm_setcc\(cc\);/        cc = CC_AE;\n    }\n    asm_setcc(cc);/'
mut syscall6-order tl0c/gen.tl sys 's/asm_b2\(0x41, 0x59\);\n        asm_b2\(0x41, 0x58\);/asm_b2(0x41, 0x58);\n        asm_b2(0x41, 0x59);/'
mut write-bound x86.tl wr 's/(asm_cmp_rax_rcx\(\);\n    asm_jcc\()ASM_CC_A(, trap\);\n    asm_movabs_rax\(addr\);)/$1 3$2/'
mut mprotect-js tl0c/gen.tl prot 's/asm_jcc\(8, t0_g_trap\);/asm_jcc(9, t0_g_trap);/'
mut call2-args tl0c/gen.tl c2 's/asm_pop_rsi\(\);\n            asm_pop_rdi\(\);\n            asm_pop_rax\(\);\n            asm_b3\(0x48, 0x89, 0xe2\);/asm_pop_rdi();\n            asm_pop_rsi();\n            asm_pop_rax();\n            asm_b3(0x48, 0x89, 0xe2);/'
mut vol-restore tl0c/gen.tl sys 's/        if push == 0 \{\n            j = 8 - i;/        if push == 0 {\n            j = first + i;/'
echo "tvx intrinsics mutants: $pass/$((pass + fail)) refuted"
[ $fail = 0 ]
