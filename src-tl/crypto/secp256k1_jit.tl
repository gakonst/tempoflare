// Opt-in generated x86-64 code for secp256k1.tl's public-data engine
// (ecrecover), as crypto/keccak_jit.tl is for keccak. Build: ...
// crypto/secp256k1.tl crypto/x86_jit.tl crypto/secp256k1_jit.tl YOURS.tl.
//   secp256k1_use_jit()      ecrecover's doublings, additions, square root,
//                            and its two inversions (1/Z mod p, 1/r mod n)
//                            run the code built here; returns 1 (0, staying
//                            on the tl0 code, if k6v cannot be located)
//   secp256k1_use_generic()  back to the tl0 code; returns 0
// Results are the same either way: src-tl/tests/crypto_secp256k1.tl runs
// every vector on both, and drivers/secp256k1_jit_check.tl compares the
// generated routines with the tl0 ones on edge and random operands, the
// doubling / infinity cases of the additions and crafted ecrecover inputs.
// Signing and every ct_ function stay on the tl0 code: this is public data
// only, and the inversion is variable time.
//
// Built with x86_jit.tl's encoder into one 64 KB page (then read+exec).
// Field elements stay in k6v slots (four 64-bit limbs, fully reduced below
// p): every operation loads its operands from memory and stores a fully
// reduced result, so the generator needs no register allocation.
//   KJ_SQR, KJ_MUL  internal subroutines [rdi] = [rsi]^2, [rsi] [rcx] mod p:
//                   the 512-bit product (mulx rows with adcx / adox carry
//                   chains when cpuid has BMI2 and ADX, else mul with
//                   product scanning) in r8..r15, 2^256 = 2^32 + 977 folded
//                   twice, one conditional subtraction of p; they keep rbx
//                   (k6v), rbp (2^32 + 977), rsi and rdi
// Entry points, called as call2(f, x, y) with absolute addresses (SysV:
// they save rbx, rbp and r12..r15):
//   dbl(&p, &q)     q = 2p for the Jacobian point at slots p..p+2 (3M + 4S)
//   madd(&x, &y)    K6_ACC += (x, y) affine (8M + 3S); returns 1 and leaves
//                   K6_ACC untouched when h = 0 (equal x: the tl0 code then
//                   doubles or goes to infinity), else 0
//   jadd(&x, &y)    K6_ACC += (x, y, z) Jacobian (12M + 4S), &z in the
//                   argument word; returns like madd
//   mul(&d, &a)     d = a b mod p, &b in the argument word
//   sqrn(&d, &a)    d = a^(2^k), k >= 1 in the count word
//   binv(&d, &a)    d = 1/a mod m (safegcd, variable time), &m in the
//                   argument word (slot KJ_PSL or KJ_NSL); 0 < a < m
//   rtab(&e, _)     the R-table entry e..e+4 = K6_ACC's X, beta X, Y, -Y, Z
// Scratch: k6v slots KJ_T..KJ_T + 15 (the tl0 point code uses K6_T only
// inside its own calls), p and n at slots KJ_PSL and KJ_NSL, the argument
// words at slot KJ_W.

const KJ_RAX = 0;
const KJ_RCX = 1;
const KJ_RDX = 2;
const KJ_RBX = 3;
const KJ_RBP = 5;
const KJ_RSI = 6;
const KJ_RDI = 7;
const KJ_R8 = 8;
const KJ_R12 = 12;
const KJ_R13 = 13;
const KJ_R14 = 14;
const KJ_R15 = 15;
const KJ_CC_C = 2;
const KJ_CC_NC = 3;
const KJ_CC_Z = 4;
const KJ_CC_NZ = 5;
// opcodes in the r/m,r (store) direction; + 2 is the r,r/m (load) direction
const KJ_OADD = 0x01;
const KJ_OADC = 0x11;
const KJ_OSUB = 0x29;
const KJ_OSBB = 0x19;
const KJ_OOR = 0x09;
const KJ_OAND = 0x21;
const KJ_OXOR = 0x31;
const KJ_OMOV = 0x89;
const KJ_OCMP = 0x39;
const KJ_OTEST = 0x85;

@slots(k6v, 16, K6_T) const KJ_T = 16;      // scratch slots 16..31
@slots(k6v, 1) const KJ_PSL = 37;    // p
@slots(k6v, 1) const KJ_NSL = 38;    // n
@slots(k6v, 1) const KJ_W = 39;      // k6v[KJ_W * 4] pointer argument, k6v[KJ_W * 4 + 1] count

var kj_epi: [u64; 8];   // forward jumps to the current entry's epilogue
var kj_nepi: u64;
var kj_page: u64;
var kj_off_sqr: u64;
var kj_off_mul: u64;
var kj_saved: [u8; 6] = "35cdef";
var kj_e_dbl: u64;
var kj_e_madd: u64;
var kj_e_jadd: u64;
var kj_e_mul: u64;
var kj_e_sqrn: u64;
var kj_e_binv: u64;
var kj_e_rtab: u64;
var kj_e_rtab2: u64;
var kj_e_shamir: u64;
var kj_adx_ok: u64;
var kj_adx_off: u64;   // 1: build the plain mul forms even when ADX is there

// ---- encoder forms (x86_jit.tl's buffer and REX / ModRM helpers) ----

// op reg, [base + disp] (load-direction op) or op [base + disp], reg.
fn kj_m(op: u64, reg: u64, base: u64, disp: u64) -> u64 {
    return xj_asm_m64(op, reg, base, disp);
}

// dst op= src (op in the r/m,r direction).
fn kj_rr(op: u64, dst: u64, src: u64) -> u64 {
    return xj_asm_rr64(op, dst, src);
}

// 83 /ext ib on a register (ext 2 adc, 3 sbb).
fn kj_i8(ext: u64, r: u64, imm: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0x83);
    xj_modrm_rr(ext, r);
    return xj_b(imm);
}

// mul qword [base + disp] / mul r: rdx:rax = rax * operand.
fn kj_mulm(base: u64, disp: u64) -> u64 {
    xj_rex(1, 0, base);
    xj_b(0xf7);
    return xj_modrm_m(4, base, disp);
}

// mov r, imm64.
fn kj_movi(r: u64, imm: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0xb8 | (r & 7));
    xj_d32(imm);
    return xj_d32(imm >> 32);
}

// xor r32, r32.
fn kj_zero(r: u64) -> u64 {
    return xj_asm_rr32(KJ_OXOR, r, r);
}

// cmovcc dst, src.
fn kj_cmov(cc: u64, dst: u64, src: u64) -> u64 {
    xj_rex(1, dst, src);
    xj_b(0x0f);
    xj_b(0x40 | cc);
    return xj_modrm_rr(dst, src);
}

// lea r, [base + disp].
fn kj_lea(r: u64, base: u64, disp: u64) -> u64 {
    xj_rex(1, r, base);
    xj_b(0x8d);
    return xj_modrm_m(r, base, disp);
}

fn kj_jcc(cc: u64, target: u64) -> u64 {
    xj_b(0x0f);
    xj_b(0x80 | cc);
    return xj_d32(wsub(target, xj_pos + 4));
}

// Forward jcc / jmp rel32: returns the rel32's offset for kj_patch.
fn kj_jcc_fwd(cc: u64) -> u64 {
    xj_b(0x0f);
    xj_b(0x80 | cc);
    let at = xj_pos;
    xj_d32(0);
    return at;
}

fn kj_jmp_fwd() -> u64 {
    xj_b(0xe9);
    let at = xj_pos;
    xj_d32(0);
    return at;
}

// Points the rel32 at offset at to the current position.
// (x86_jit.tl's xjk_land5 patches the rel32 after the opcode byte at at - 1;
// at, past the jump's opcode, is at least 1.)
fn kj_patch(at: u64) -> u64 {
    return xjk_land5(wsub(at, 1));
}

// ---- field operations on k6v slots (rbx = k6v) ----

@slots(k6v, s) fn kj_ds(s: u64) -> u64 {
    return 32 * s;
}

// r8..r11 = slot a.
@slots(k6v, a) fn kj_load4(a: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        kj_m(KJ_OMOV + 2, KJ_R8 + i, KJ_RBX, kj_ds(a) + 8 * i);
        i = i + 1;
    }
    return 0;
}

// slot d = r8..r11.
@slots(k6v, d) fn kj_store4(d: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        kj_m(KJ_OMOV, KJ_R8 + i, KJ_RBX, kj_ds(d) + 8 * i);
        i = i + 1;
    }
    return 0;
}

// [dbase + ddisp] = [abase + adisp], 32 bytes through rax.
fn kj_copym(dbase: u64, ddisp: u64, abase: u64, adisp: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        kj_m(KJ_OMOV + 2, KJ_RAX, abase, adisp + 8 * i);
        kj_m(KJ_OMOV, KJ_RAX, dbase, ddisp + 8 * i);
        i = i + 1;
    }
    return 0;
}

@slots(k6v, d, a) fn kj_copy(d: u64, a: u64) -> u64 {
    return kj_copym(KJ_RBX, kj_ds(d), KJ_RBX, kj_ds(a));
}

// Operands and results inside the generated entries are lazy: below 2^256
// and congruent mod p, not necessarily below p (the products skip their
// final subtraction of p). kj_canon reduces a slot fully; every entry
// reduces what it leaves for the tl0 code, and kj_bail tests h = 0 as h = 0
// or h = p.

// d = a + b mod p (lazy): s = a + b, a carry out adds 2^32 + 977 (2^256 mod
// p); a second carry leaves s below 2^32 + 977, which takes it once more
// without a carry.
@slots(k6v, d, a, b) fn kj_add(d: u64, a: u64, b: u64) -> u64 {
    kj_load4(a);
    kj_m(KJ_OADD + 2, KJ_R8, KJ_RBX, kj_ds(b));
    kj_m(KJ_OADC + 2, KJ_R8 + 1, KJ_RBX, kj_ds(b) + 8);
    kj_m(KJ_OADC + 2, KJ_R8 + 2, KJ_RBX, kj_ds(b) + 16);
    kj_m(KJ_OADC + 2, KJ_R8 + 3, KJ_RBX, kj_ds(b) + 24);
    kj_rr(KJ_OSBB, KJ_RAX, KJ_RAX);
    kj_rr(KJ_OAND, KJ_RAX, KJ_RBP);
    kj_rr(KJ_OADD, KJ_R8, KJ_RAX);
    kj_i8(2, KJ_R8 + 1, 0);
    kj_i8(2, KJ_R8 + 2, 0);
    kj_i8(2, KJ_R8 + 3, 0);
    kj_rr(KJ_OSBB, KJ_RAX, KJ_RAX);
    kj_rr(KJ_OAND, KJ_RAX, KJ_RBP);
    kj_rr(KJ_OADD, KJ_R8, KJ_RAX);
    return kj_store4(d);
}

// d = a - b mod p (lazy): a borrow subtracts 2^32 + 977 (adds p mod 2^256);
// a second borrow leaves at least 2^256 - 2^32 - 977, which takes it once
// more without a borrow.
@slots(k6v, d, a, b) fn kj_sub(d: u64, a: u64, b: u64) -> u64 {
    kj_load4(a);
    kj_m(KJ_OSUB + 2, KJ_R8, KJ_RBX, kj_ds(b));
    kj_m(KJ_OSBB + 2, KJ_R8 + 1, KJ_RBX, kj_ds(b) + 8);
    kj_m(KJ_OSBB + 2, KJ_R8 + 2, KJ_RBX, kj_ds(b) + 16);
    kj_m(KJ_OSBB + 2, KJ_R8 + 3, KJ_RBX, kj_ds(b) + 24);
    kj_rr(KJ_OSBB, KJ_RAX, KJ_RAX);
    kj_rr(KJ_OAND, KJ_RAX, KJ_RBP);
    kj_rr(KJ_OSUB, KJ_R8, KJ_RAX);
    kj_i8(3, KJ_R8 + 1, 0);
    kj_i8(3, KJ_R8 + 2, 0);
    kj_i8(3, KJ_R8 + 3, 0);
    kj_rr(KJ_OSBB, KJ_RAX, KJ_RAX);
    kj_rr(KJ_OAND, KJ_RAX, KJ_RBP);
    kj_rr(KJ_OSUB, KJ_R8, KJ_RAX);
    return kj_store4(d);
}

@slots(k6v, d, a, b) fn kj_mul(d: u64, a: u64, b: u64) -> u64 {
    kj_lea(KJ_RSI, KJ_RBX, kj_ds(a));
    kj_lea(KJ_RCX, KJ_RBX, kj_ds(b));
    kj_lea(KJ_RDI, KJ_RBX, kj_ds(d));
    return xj_asm_call32(kj_off_mul);
}

@slots(k6v, d, a) fn kj_sqr(d: u64, a: u64) -> u64 {
    kj_lea(KJ_RSI, KJ_RBX, kj_ds(a));
    kj_lea(KJ_RDI, KJ_RBX, kj_ds(d));
    return xj_asm_call32(kj_off_sqr);
}

// rdx:rax added k times into column c's accumulator r(8+c), r(9+c),
// r(10+c) (two registers for the top column 6).
fn kj_acc(c: u64, k: u64) -> u64 {
    let i = 0;
    while i < k fuel 2 {
        kj_rr(KJ_OADD, KJ_R8 + c, KJ_RAX);
        kj_rr(KJ_OADC, KJ_R8 + c + 1, KJ_RDX);
        if c < 6 {
            kj_i8(2, KJ_R8 + c + 2, 0);
        }
        i = i + 1;
    }
    return 0;
}

// The 512-bit product in r8..r15 -> [rdi], below 2^256 (fully reduced when
// canon) (rcx scratch).
fn kj_reduce(canon: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        kj_rr(KJ_OMOV, KJ_RAX, KJ_RBP);
        xj_mul(KJ_R12 + i);
        if i > 0 {
            kj_rr(KJ_OADD, KJ_RAX, KJ_RCX);
            kj_i8(2, KJ_RDX, 0);
        }
        kj_rr(KJ_OADD, KJ_R8 + i, KJ_RAX);
        kj_i8(2, KJ_RDX, 0);
        kj_rr(KJ_OMOV, KJ_RCX, KJ_RDX);
        i = i + 1;
    }
    // the top word (< 2^34) times 2^32 + 977
    kj_rr(KJ_OMOV, KJ_RAX, KJ_RBP);
    xj_mul(KJ_RCX);
    kj_rr(KJ_OADD, KJ_R8, KJ_RAX);
    kj_rr(KJ_OADC, KJ_R8 + 1, KJ_RDX);
    kj_i8(2, KJ_R8 + 2, 0);
    kj_i8(2, KJ_R8 + 3, 0);
    return kj_reduce_tail(canon);
}

// After the second fold (carry out in CF): to a value below 2^256 at [rdi]
// (lazy, canon 0: congruent mod p, maybe in [p, 2^256)) or the fully
// reduced one (canon 1), then ret.
fn kj_reduce_tail(canon: u64) -> u64 {
    // a carry out leaves a small value: add 2^32 + 977 once more
    kj_rr(KJ_OSBB, KJ_RAX, KJ_RAX);
    kj_rr(KJ_OAND, KJ_RAX, KJ_RBP);
    kj_rr(KJ_OADD, KJ_R8, KJ_RAX);
    kj_i8(2, KJ_R8 + 1, 0);
    kj_i8(2, KJ_R8 + 2, 0);
    kj_i8(2, KJ_R8 + 3, 0);
    if canon == 1 {
        kj_canon_r();
    }
    let i = 0;
    while i < 4 fuel 4 {
        kj_m(KJ_OMOV, KJ_R8 + i, KJ_RDI, 8 * i);
        i = i + 1;
    }
    return xj_asm_ret();
}

// r8..r11 (below 2^256) -> fully reduced: >= p takes value + 2^32 + 977
// mod 2^256 (r12..r15 scratch, rbp = 2^32 + 977).
fn kj_canon_r() -> u64 {
    kj_rr(KJ_OMOV, KJ_R12, KJ_R8);
    kj_rr(KJ_OADD, KJ_R12, KJ_RBP);
    kj_rr(KJ_OMOV, KJ_R13, KJ_R8 + 1);
    kj_i8(2, KJ_R13, 0);
    kj_rr(KJ_OMOV, KJ_R14, KJ_R8 + 2);
    kj_i8(2, KJ_R14, 0);
    kj_rr(KJ_OMOV, KJ_R15, KJ_R8 + 3);
    kj_i8(2, KJ_R15, 0);
    kj_cmov(KJ_CC_C, KJ_R8, KJ_R12);
    kj_cmov(KJ_CC_C, KJ_R8 + 1, KJ_R13);
    kj_cmov(KJ_CC_C, KJ_R8 + 2, KJ_R14);
    return kj_cmov(KJ_CC_C, KJ_R8 + 3, KJ_R15);
}

// The value at [base + disp] (below 2^256) fully reduced in place (r8..r15
// scratch, rbp = 2^32 + 977).
fn kj_canon_m(base: u64, disp: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        kj_m(KJ_OMOV + 2, KJ_R8 + i, base, disp + 8 * i);
        i = i + 1;
    }
    kj_canon_r();
    i = 0;
    while i < 4 fuel 4 {
        kj_m(KJ_OMOV, KJ_R8 + i, base, disp + 8 * i);
        i = i + 1;
    }
    return 0;
}

@slots(k6v, a) fn kj_canon(a: u64) -> u64 {
    return kj_canon_m(KJ_RBX, kj_ds(a));
}

// Slots a..a+n-1 fully reduced.
@slots(k6v, a) fn kj_canon_n(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 64 {
        kj_canon(a + i);
        i = i + 1;
    }
    return 0;
}

// KJ_MUL (sq 0) and KJ_SQR (sq 1, cross products added twice).
fn kj_gen_mul(sq: u64, canon: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        kj_zero(KJ_R8 + i);
        i = i + 1;
    }
    let c = 0;
    while c < 7 fuel 7 {
        i = 0;
        while i < 4 fuel 4 {
            if i <= c {
                let j = c - i;
                if j < 4 && (sq == 0 || j >= i) {
                    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RSI, 8 * i);
                    if sq == 0 {
                        kj_mulm(KJ_RCX, 8 * j);
                        kj_acc(c, 1);
                    } else {
                        kj_mulm(KJ_RSI, 8 * j);
                        if i == j {
                            kj_acc(c, 1);
                        } else {
                            kj_acc(c, 2);
                        }
                    }
                }
            }
            i = i + 1;
        }
        c = c + 1;
    }
    return kj_reduce(canon);
}

// ---- BMI2 / ADX forms (mulx, adcx, adox), used when cpuid has both ----

// VEX.LZ.F2.0F38.W1 F6 (mulx reg = hi, vvvv = lo, rm).
fn kj_vex_mulx(hi: u64, lo: u64, rm: u64) -> u64 {
    xj_b(0xc4);
    xj_b(((1 ^ ((hi >> 3) & 1)) << 7) | 0x40 | ((1 ^ ((rm >> 3) & 1)) << 5) | 0x02);
    xj_b(0x80 | ((15 ^ lo) << 3) | 0x03);
    return xj_b(0xf6);
}

// mulx hi, lo, [base + disp] / mulx hi, lo, r: hi:lo = rdx * operand.
fn kj_mulxm(hi: u64, lo: u64, base: u64, disp: u64) -> u64 {
    kj_vex_mulx(hi, lo, base);
    return xj_modrm_m(hi, base, disp);
}

fn kj_mulxr(hi: u64, lo: u64, r: u64) -> u64 {
    kj_vex_mulx(hi, lo, r);
    return xj_modrm_rr(hi, r);
}

// adcx (pre 0x66) / adox (pre 0xf3) dst, src.
fn kj_adx(pre: u64, dst: u64, src: u64) -> u64 {
    xj_b(pre);
    xj_rex(1, dst, src);
    xj_b(0x0f);
    xj_b(0x38);
    xj_b(0xf6);
    return xj_modrm_rr(dst, src);
}

fn kj_adcx(dst: u64, src: u64) -> u64 {
    return kj_adx(0x66, dst, src);
}

fn kj_adox(dst: u64, src: u64) -> u64 {
    return kj_adx(0xf3, dst, src);
}

// The 512-bit product in r8..r15 -> [rdi] as kj_reduce, with mulx and
// two carry chains (rbp is reloaded with 2^32 + 977; rax, rcx, rdx and
// r12..r15 are scratch).
fn kj_reducex(canon: u64) -> u64 {
    kj_movi(KJ_RBP, K6_C);
    kj_rr(KJ_OMOV, KJ_RDX, KJ_RBP);
    kj_zero(KJ_RAX);
    let i = 0;
    while i < 3 fuel 3 {
        kj_mulxr(KJ_RCX, KJ_RAX, KJ_R12 + i);
        kj_adcx(KJ_R8 + i, KJ_RAX);
        kj_adox(KJ_R8 + i + 1, KJ_RCX);
        i = i + 1;
    }
    kj_mulxr(KJ_R12, KJ_RAX, KJ_R15);
    kj_adcx(KJ_R8 + 3, KJ_RAX);
    kj_movi(KJ_RAX, 0);
    kj_adox(KJ_R12, KJ_RAX);
    kj_i8(2, KJ_R12, 0);
    // the top word (< 2^34) times 2^32 + 977
    kj_mulxr(KJ_RCX, KJ_RAX, KJ_R12);
    kj_rr(KJ_OADD, KJ_R8, KJ_RAX);
    kj_rr(KJ_OADC, KJ_R8 + 1, KJ_RCX);
    kj_i8(2, KJ_R8 + 2, 0);
    kj_i8(2, KJ_R8 + 3, 0);
    return kj_reduce_tail(canon);
}

// KJ_MUL (sq 0: four mulx rows, adcx / adox chains) and KJ_SQR (sq 1: the
// six cross products, doubled, plus the four squares) on BMI2 / ADX.
fn kj_gen_mulx(sq: u64, canon: u64) -> u64 {
    let i = 0;
    if sq == 0 {
        kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RCX, 0);
        kj_mulxm(KJ_R8 + 1, KJ_R8, KJ_RSI, 0);
        i = 1;
        while i < 4 fuel 3 {
            kj_mulxm(KJ_R8 + i + 1, KJ_RAX, KJ_RSI, 8 * i);
            if i == 1 {
                kj_rr(KJ_OADD, KJ_R8 + i, KJ_RAX);
            } else {
                kj_rr(KJ_OADC, KJ_R8 + i, KJ_RAX);
            }
            i = i + 1;
        }
        kj_i8(2, KJ_R12, 0);
        i = 1;
        while i < 4 fuel 3 {
            kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RCX, 8 * i);
            kj_zero(KJ_R12 + i);
            let j = 0;
            while j < 4 fuel 4 {
                kj_mulxm(KJ_RBP, KJ_RAX, KJ_RSI, 8 * j);
                kj_adcx(KJ_R8 + i + j, KJ_RAX);
                kj_adox(KJ_R8 + i + j + 1, KJ_RBP);
                j = j + 1;
            }
            kj_i8(2, KJ_R12 + i, 0);
            i = i + 1;
        }
        return kj_reducex(canon);
    }
    // a0 * (a1, a2, a3) at 1..4
    kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RSI, 0);
    kj_mulxm(KJ_R8 + 2, KJ_R8 + 1, KJ_RSI, 8);
    kj_mulxm(KJ_R8 + 3, KJ_RAX, KJ_RSI, 16);
    kj_rr(KJ_OADD, KJ_R8 + 2, KJ_RAX);
    kj_mulxm(KJ_R12, KJ_RAX, KJ_RSI, 24);
    kj_rr(KJ_OADC, KJ_R8 + 3, KJ_RAX);
    kj_i8(2, KJ_R12, 0);
    // a1 * (a2, a3) at 3..5
    kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RSI, 8);
    kj_zero(KJ_R13);
    kj_mulxm(KJ_RBP, KJ_RAX, KJ_RSI, 16);
    kj_adcx(KJ_R8 + 3, KJ_RAX);
    kj_adox(KJ_R12, KJ_RBP);
    kj_mulxm(KJ_RBP, KJ_RAX, KJ_RSI, 24);
    kj_adcx(KJ_R12, KJ_RAX);
    kj_adox(KJ_R13, KJ_RBP);
    kj_i8(2, KJ_R13, 0);
    // a2 * a3 at 5..6
    kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RSI, 16);
    kj_zero(KJ_R14);
    kj_mulxm(KJ_RBP, KJ_RAX, KJ_RSI, 24);
    kj_rr(KJ_OADD, KJ_R13, KJ_RAX);
    kj_rr(KJ_OADC, KJ_R14, KJ_RBP);
    // doubled, the carry in r15
    kj_zero(KJ_R15);
    kj_rr(KJ_OADD, KJ_R8 + 1, KJ_R8 + 1);
    i = 2;
    while i < 7 fuel 5 {
        kj_rr(KJ_OADC, KJ_R8 + i, KJ_R8 + i);
        i = i + 1;
    }
    kj_i8(2, KJ_R15, 0);
    // plus a_i^2 at 2i, 2i + 1
    kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RSI, 0);
    kj_mulxr(KJ_RBP, KJ_R8, KJ_RDX);
    kj_rr(KJ_OADD, KJ_R8 + 1, KJ_RBP);
    i = 1;
    while i < 4 fuel 3 {
        kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RSI, 8 * i);
        kj_mulxr(KJ_RBP, KJ_RAX, KJ_RDX);
        kj_rr(KJ_OADC, KJ_R8 + 2 * i, KJ_RAX);
        kj_rr(KJ_OADC, KJ_R8 + 2 * i + 1, KJ_RBP);
        i = i + 1;
    }
    return kj_reducex(canon);
}

// ---- entry points ----

fn kj_prologue(base: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        xj_asm_push(xj_hexv(kj_saved[i]));
        i = i + 1;
    }
    kj_movi(KJ_RBX, base);
    kj_movi(KJ_RBP, K6_C);
    kj_nepi = 0;
    return 0;
}

// Returns 1 from the entry when slot h is 0 mod p: a lazy difference of
// equal residues is 0 or p (kj_sub).
@slots(k6v, h) fn kj_bail(h: u64) -> u64 {
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RBX, kj_ds(h));
    kj_m(KJ_OOR + 2, KJ_RAX, KJ_RBX, kj_ds(h) + 8);
    kj_m(KJ_OOR + 2, KJ_RAX, KJ_RBX, kj_ds(h) + 16);
    kj_m(KJ_OOR + 2, KJ_RAX, KJ_RBX, kj_ds(h) + 24);
    let zero = kj_jcc_fwd(KJ_CC_Z);
    // h = p: limbs 1..3 all ones (their and, plus 1, is 0) and limb 0 p's
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RBX, kj_ds(h) + 8);
    kj_m(KJ_OAND + 2, KJ_RAX, KJ_RBX, kj_ds(h) + 16);
    kj_m(KJ_OAND + 2, KJ_RAX, KJ_RBX, kj_ds(h) + 24);
    xj_asm_addi64(KJ_RAX, 1);
    let skip = kj_jcc_fwd(KJ_CC_NZ);
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RBX, kj_ds(h));
    kj_m(KJ_OCMP + 2, KJ_RAX, KJ_RBX, kj_ds(KJ_PSL));
    let skip2 = kj_jcc_fwd(KJ_CC_NZ);
    kj_patch(zero);
    kj_movi(KJ_RAX, 1);
    if kj_nepi >= 8 {
        exit(21);
    }
    kj_epi[kj_nepi] = kj_jmp_fwd();
    kj_nepi = kj_nepi + 1;
    kj_patch(skip);
    return kj_patch(skip2);
}

// rax = 0, then the epilogue: restores the saved registers and returns
// (kj_bail's jumps land after the xor, with rax = 1).
fn kj_epilogue_bail() -> u64 {
    kj_zero(KJ_RAX);
    kj_land_epi();
    return kj_epilogue_tail();
}

// Lands kj_bail's jumps here.
fn kj_land_epi() -> u64 {
    let i = 0;
    while i < kj_nepi && i < 8 fuel 8 {
        kj_patch(kj_epi[i]);
        i = i + 1;
    }
    kj_nepi = 0;
    return 0;
}

fn kj_epilogue_tail() -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        xj_asm_pop(xj_hexv(kj_saved[5 - i]));
        i = i + 1;
    }
    return xj_asm_ret();
}

// dbl(&p, &q): q = 2p (libsecp256k1's gej_double, 3M + 4S): L = 3 X^2 / 2
// (X^2 plus its half),
// S = Y^2, T = X S, X3 = L^2 - 2T, Y3 = L (T - X3) - S^2, Z3 = Y Z.
fn kj_gen_dbl(base: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    let px = KJ_T;
    let py = KJ_T + 1;
    let pz = KJ_T + 2;
    let s = KJ_T + 3;
    let l = KJ_T + 4;
    let t = KJ_T + 5;
    let x3 = KJ_T + 10;
    let y3 = KJ_T + 11;
    let z3 = KJ_T + 12;
    kj_copym(KJ_RBX, kj_ds(px), KJ_RDI, 0);
    kj_copym(KJ_RBX, kj_ds(py), KJ_RDI, 32);
    kj_copym(KJ_RBX, kj_ds(pz), KJ_RDI, 64);
    xj_asm_push(KJ_RSI);
    kj_mul(z3, py, pz);
    kj_sqr(s, py);
    kj_sqr(l, px);
    kj_halve(t, l, KJ_PSL);
    kj_movi(KJ_RBP, K6_C);
    kj_add(l, l, t);
    kj_mul(t, px, s);
    kj_sqr(x3, l);
    kj_sub(x3, x3, t);
    kj_sub(x3, x3, t);
    kj_sqr(s, s);
    kj_sub(t, t, x3);
    kj_mul(y3, l, t);
    kj_sub(y3, y3, s);
    kj_canon(x3);
    kj_canon(y3);
    kj_canon(z3);
    xj_asm_pop(KJ_RSI);
    kj_copym(KJ_RSI, 0, KJ_RBX, kj_ds(x3));
    kj_copym(KJ_RSI, 32, KJ_RBX, kj_ds(y3));
    kj_copym(KJ_RSI, 64, KJ_RBX, kj_ds(z3));
    kj_epilogue_bail();
    return at;
}

// madd(&x, &y): K6_ACC += (x, y), add-1998-cmo-2 with Z2 = 1.
fn kj_gen_madd(base: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    let x = KJ_T;
    let y = KJ_T + 1;
    kj_copym(KJ_RBX, kj_ds(x), KJ_RDI, 0);
    kj_copym(KJ_RBX, kj_ds(y), KJ_RSI, 0);
    kj_madd_zp(K6_ACC + 2);
    kj_canon_n(K6_ACC, 3);
    kj_epilogue_bail();
    return at;
}

// K6_ACC += (x, y) at KJ_T, KJ_T + 1; kj_bail when h = 0. With a zs
// the point is (x, y, 1 / k6v[zs]) instead (libsecp256k1's add_zinv: the
// powers of Z1 zs replace those of Z1, Z3 stays Z1 h), for an accumulator
// on the curve isomorphic under the R table's Z: kj_madd_zp with zp the
// accumulator's Z1 (K6_ACC + 2), or kj_madd_zs.
@slots(k6v, zs) fn kj_madd_zs(zs: u64) -> u64 {
    kj_mul(KJ_T + 11, K6_ACC + 2, zs);
    return kj_madd_zp(KJ_T + 11);
}

// zp: Z1, or Z1 zs at KJ_T + 11.
@slots(k6v, zp) fn kj_madd_zp(zp: u64) -> u64 {
    let x = KJ_T;
    let y = KJ_T + 1;
    let z1z1 = KJ_T + 2;
    let u2 = KJ_T + 3;
    let s2 = KJ_T + 4;
    let h = KJ_T + 5;
    let r = KJ_T + 6;
    let h2 = KJ_T + 7;
    let h3 = KJ_T + 8;
    let v = KJ_T + 9;
    let x3 = KJ_T + 10;
    let x1 = K6_ACC;
    let y1 = K6_ACC + 1;
    let z1 = K6_ACC + 2;
    kj_sqr(z1z1, zp);
    kj_mul(u2, x, z1z1);
    kj_mul(s2, y, zp);
    kj_mul(s2, s2, z1z1);
    kj_sub(h, u2, x1);
    kj_sub(r, s2, y1);
    kj_bail(h);
    kj_sqr(h2, h);
    kj_mul(h3, h, h2);
    kj_mul(v, x1, h2);
    kj_sqr(x3, r);
    kj_sub(x3, x3, h3);
    kj_sub(x3, x3, v);
    kj_sub(x3, x3, v);
    kj_mul(z1, z1, h);
    kj_sub(v, v, x3);
    kj_mul(v, v, r);
    kj_mul(h3, y1, h3);
    kj_sub(y1, v, h3);
    return kj_copy(x1, x3);
}

// jadd(&x, &y), &z in k6v[KJ_W * 4]: K6_ACC += (x, y, z), add-1998-cmo-2.
fn kj_gen_jadd(base: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    let x = KJ_T;
    let y = KJ_T + 1;
    let z = KJ_T + 2;
    kj_copym(KJ_RBX, kj_ds(x), KJ_RDI, 0);
    kj_copym(KJ_RBX, kj_ds(y), KJ_RSI, 0);
    kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RBX, kj_ds(KJ_W));
    kj_copym(KJ_RBX, kj_ds(z), KJ_RDX, 0);
    kj_jadd_body();
    kj_canon_n(K6_ACC, 3);
    kj_epilogue_bail();
    return at;
}

// K6_ACC += (x, y, z) at KJ_T..KJ_T + 2; kj_bail when h = 0.
fn kj_jadd_body() -> u64 {
    let x = KJ_T;
    let y = KJ_T + 1;
    let z = KJ_T + 2;
    let z1z1 = KJ_T + 3;
    let z2z2 = KJ_T + 4;
    let u1 = KJ_T + 5;
    let u2 = KJ_T + 6;
    let s1 = KJ_T + 7;
    let s2 = KJ_T + 8;
    let h = KJ_T + 9;
    let r = KJ_T + 10;
    let h2 = KJ_T + 11;
    let h3 = KJ_T + 12;
    let v = KJ_T + 13;
    let x3 = KJ_T + 14;
    let x1 = K6_ACC;
    let y1 = K6_ACC + 1;
    let z1 = K6_ACC + 2;
    kj_sqr(z1z1, z1);
    kj_sqr(z2z2, z);
    kj_mul(u1, x1, z2z2);
    kj_mul(u2, x, z1z1);
    kj_mul(s1, y1, z);
    kj_mul(s1, s1, z2z2);
    kj_mul(s2, y, z1);
    kj_mul(s2, s2, z1z1);
    kj_sub(h, u2, u1);
    kj_sub(r, s2, s1);
    kj_bail(h);
    kj_sqr(h2, h);
    kj_mul(h3, h, h2);
    kj_mul(v, u1, h2);
    kj_sqr(x3, r);
    kj_sub(x3, x3, h3);
    kj_sub(x3, x3, v);
    kj_sub(x3, x3, v);
    kj_mul(z1, z1, z);
    kj_mul(z1, z1, h);
    kj_sub(v, v, x3);
    kj_mul(v, v, r);
    kj_mul(h3, s1, h3);
    kj_sub(y1, v, h3);
    return kj_copy(x1, x3);
}

// ---- binary inversion (public data, variable time) ----

// test r, imm32 / shrd dst, src, 1 / rcr r, 1 / neg r / jmp rel32 back.
fn kj_test(r: u64, imm: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0xf7);
    xj_modrm_rr(0, r);
    return xj_d32(imm);
}

fn kj_rcr1(r: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0xd1);
    return xj_modrm_rr(3, r);
}

fn kj_neg(r: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0xf7);
    return xj_modrm_rr(3, r);
}

// rax, rcx, rdx, rsi = slot m's limbs and rbp (rbp = 0 or all ones).
@slots(k6v, m) fn kj_masked(m: u64) -> u64 {
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RBX, kj_ds(m));
    kj_rr(KJ_OAND, KJ_RAX, KJ_RBP);
    kj_m(KJ_OMOV + 2, KJ_RCX, KJ_RBX, kj_ds(m) + 8);
    kj_rr(KJ_OAND, KJ_RCX, KJ_RBP);
    kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RBX, kj_ds(m) + 16);
    kj_rr(KJ_OAND, KJ_RDX, KJ_RBP);
    kj_m(KJ_OMOV + 2, KJ_RSI, KJ_RBX, kj_ds(m) + 24);
    return kj_rr(KJ_OAND, KJ_RSI, KJ_RBP);
}

// slot d = x / 2 mod m (x < 2^256, m odd at slot m): (x + (m if x odd))
// >> 1, the carry out of the sum shifted back in as bit 255.
@slots(k6v, d, x, m) fn kj_halve(d: u64, x: u64, m: u64) -> u64 {
    kj_m(KJ_OMOV + 2, KJ_RBP, KJ_RBX, kj_ds(x));
    kj_i8(4, KJ_RBP, 1);
    kj_neg(KJ_RBP);
    kj_masked(m);
    kj_m(KJ_OADD + 2, KJ_RAX, KJ_RBX, kj_ds(x));
    kj_m(KJ_OADC + 2, KJ_RCX, KJ_RBX, kj_ds(x) + 8);
    kj_m(KJ_OADC + 2, KJ_RDX, KJ_RBX, kj_ds(x) + 16);
    kj_m(KJ_OADC + 2, KJ_RSI, KJ_RBX, kj_ds(x) + 24);
    kj_rcr1(KJ_RSI);
    kj_rcr1(KJ_RDX);
    kj_rcr1(KJ_RCX);
    kj_rcr1(KJ_RAX);
    kj_m(KJ_OMOV, KJ_RAX, KJ_RBX, kj_ds(d));
    kj_m(KJ_OMOV, KJ_RCX, KJ_RBX, kj_ds(d) + 8);
    kj_m(KJ_OMOV, KJ_RDX, KJ_RBX, kj_ds(d) + 16);
    return kj_m(KJ_OMOV, KJ_RSI, KJ_RBX, kj_ds(d) + 24);
}

// ---- inversion by safegcd, variable time (public data only) ----
// binv(&d, &a), &m in the argument word (slot KJ_PSL: p, else KJ_NSL: n):
// d = 1/a mod m for 0 < a < m. Bernstein-Yang divsteps in batches of 62
// with the variable-time step of libsecp256k1's modinv64_var (eta, the
// trailing zeros of g skipped at once, up to 6 low bits of g cleared per
// step through a table-free inverse of f mod 2^k), then the 2x2 matrix
// applied to f, g and to d, e (5 signed 62-bit limbs each) with one-operand
// imul (signed 64 x 64 -> 128), d and e kept divisible out of 2^62 by
// adding md, me times m (md = -(cd / m) mod 2^62). It stops when g = 0;
// then f = +-1 and d = +-1/a, normalized into [0, m). The frame (rsp) holds
// f, g, d, e at KJ_IF.., eta and the destination pointer.
const KJ_IF = 0;
const KJ_IG = 40;
const KJ_ID = 80;
const KJ_IE = 120;
const KJ_IETA = 160;
const KJ_IDST = 168;
const KJ_IFRAME = 176;
const KJ_RSP = 4;
const KJ_M62 = 4611686018427387903;
const KJ_CC_A = 7;
const KJ_CC_NS = 9;

// imul (ext 5) / mul (4) one-operand on a register: rdx:rax = rax r.
fn kj_imul1(r: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0xf7);
    return xj_modrm_rr(5, r);
}

fn kj_imul1m(base: u64, disp: u64) -> u64 {
    xj_rex(1, 0, base);
    xj_b(0xf7);
    return xj_modrm_m(5, base, disp);
}

// shrd dst, src, n
fn kj_shrdn(dst: u64, src: u64, n: u64) -> u64 {
    xj_rex(1, src, dst);
    xj_b(0x0f);
    xj_b(0xac);
    xj_modrm_rr(src, dst);
    return xj_b(n);
}

// shl (4), shr (5) or sar (7) r, n (n >= 2) / by cl.
fn kj_sh(ext: u64, r: u64, n: u64) -> u64 {
    return xj_asm_sh64(ext, r, n);
}

fn kj_shcl(ext: u64, r: u64) -> u64 {
    xj_rex(1, 0, r);
    xj_b(0xd3);
    return xj_modrm_rr(ext, r);
}

// bsf dst, src
fn kj_bsf(dst: u64, src: u64) -> u64 {
    xj_rex(1, dst, src);
    xj_b(0x0f);
    xj_b(0xbc);
    return xj_modrm_rr(dst, src);
}

// m's signed 62-bit limbs (0: p, 1: n) and m^-1 mod 2^62.
@total fn kj_ml(which: u64, i: u64) -> u64 {
    if which == 0 {
        if i == 0 {
            return wsub(0, 4294968273);
        }
        if i == 4 {
            return 256;
        }
        return 0;
    }
    if i == 0 {
        return 4598842128380346689;
    }
    if i == 1 {
        return 3079181878673178862;
    }
    if i == 2 {
        return wsub(0, 21);
    }
    if i == 4 {
        return 256;
    }
    return 0;
}

@total fn kj_minv(which: u64) -> u64 {
    if which == 0 {
        return 2866531139136965327;
    }
    return 3815112494326173377;
}

// acc (lo, hi) (+)= x [rsp + disp] (first: mov instead).
fn kj_imac(lo: u64, hi: u64, x: u64, disp: u64, first: u64) -> u64 {
    kj_rr(KJ_OMOV, KJ_RAX, x);
    kj_imul1m(KJ_RSP, disp);
    if first == 1 {
        kj_rr(KJ_OMOV, lo, KJ_RAX);
        return kj_rr(KJ_OMOV, hi, KJ_RDX);
    }
    kj_rr(KJ_OADD, lo, KJ_RAX);
    return kj_rr(KJ_OADC, hi, KJ_RDX);
}

// (lo, hi) >>= 62, arithmetic.
fn kj_ishr(lo: u64, hi: u64) -> u64 {
    kj_shrdn(lo, hi, 62);
    return kj_sh(7, hi, 62);
}

// [rsp + off] = lo & M62 (rsi), through rcx.
fn kj_istm(off: u64, lo: u64) -> u64 {
    kj_rr(KJ_OMOV, KJ_RCX, lo);
    kj_rr(KJ_OAND, KJ_RCX, KJ_RSI);
    return kj_m(KJ_OMOV, KJ_RCX, KJ_RSP, off);
}

// One batch: 62 divsteps on the low limbs (f r8, g r9, u v q r r10..r13,
// eta r14, steps left r15), then f, g and d, e times the matrix.
fn kj_ibatch(which: u64) -> u64 {
    kj_m(KJ_OMOV + 2, KJ_R8, KJ_RSP, KJ_IF);
    kj_m(KJ_OMOV + 2, KJ_R8 + 1, KJ_RSP, KJ_IG);
    kj_m(KJ_OMOV + 2, KJ_R14, KJ_RSP, KJ_IETA);
    kj_movi(KJ_R8 + 2, 1);
    kj_zero(KJ_R8 + 3);
    kj_zero(KJ_R12);
    kj_movi(KJ_R13, 1);
    kj_movi(KJ_R15, 62);
    let top = xj_pos;
    // zeros = ctz(g | -1 << i): g >>= zeros, u, v <<= zeros, eta, i -= zeros
    kj_movi(KJ_RAX, SK_ONES);
    kj_rr(KJ_OMOV, KJ_RCX, KJ_R15);
    kj_shcl(4, KJ_RAX);
    kj_rr(KJ_OOR, KJ_RAX, KJ_R8 + 1);
    kj_bsf(KJ_RCX, KJ_RAX);
    kj_shcl(5, KJ_R8 + 1);
    kj_shcl(4, KJ_R8 + 2);
    kj_shcl(4, KJ_R8 + 3);
    kj_rr(KJ_OSUB, KJ_R14, KJ_RCX);
    kj_rr(KJ_OSUB, KJ_R15, KJ_RCX);
    let done = kj_jcc_fwd(KJ_CC_Z);
    // limit = min(eta + 1, i) after the swap below; rdx = mask of the low
    // min(limit, 6 or 4) bits
    kj_rr(KJ_OTEST, KJ_R14, KJ_R14);
    let pos = kj_jcc_fwd(KJ_CC_NS);
    // eta < 0: eta = -eta, (f, g) = (g, -f), (u, q) = (q, -u), (v, r) = (r, -v)
    kj_neg(KJ_R14);
    let j = 0;
    while j < 3 fuel 3 {
        let a = KJ_R8 + 2 * j;
        let b = KJ_R8 + 1 + 2 * j;
        if j > 0 {
            a = KJ_R8 + 1 + j;
            b = KJ_R12 + j - 1;
        }
        kj_rr(KJ_OMOV, KJ_RAX, a);
        kj_rr(KJ_OMOV, a, b);
        kj_neg(KJ_RAX);
        kj_rr(KJ_OMOV, b, KJ_RAX);
        j = j + 1;
    }
    kj_lea(KJ_RCX, KJ_R14, 1);
    kj_rr(KJ_OCMP, KJ_RCX, KJ_R15);
    kj_cmov(KJ_CC_A, KJ_RCX, KJ_R15);
    kj_neg(KJ_RCX);
    xj_asm_addi64(KJ_RCX, 64);
    kj_movi(KJ_RDX, SK_ONES);
    kj_shcl(5, KJ_RDX);
    kj_i8(4, KJ_RDX, 63);
    // w = f g (f^2 - 2) mod 2^6
    kj_rr(KJ_OMOV, KJ_RAX, KJ_R8);
    xj_imul(KJ_RAX, KJ_R8);
    kj_i8(5, KJ_RAX, 2);
    xj_imul(KJ_RAX, KJ_R8 + 1);
    xj_imul(KJ_RAX, KJ_R8);
    kj_rr(KJ_OAND, KJ_RAX, KJ_RDX);
    let upd = kj_jmp_fwd();
    kj_patch(pos);
    kj_lea(KJ_RCX, KJ_R14, 1);
    kj_rr(KJ_OCMP, KJ_RCX, KJ_R15);
    kj_cmov(KJ_CC_A, KJ_RCX, KJ_R15);
    kj_neg(KJ_RCX);
    xj_asm_addi64(KJ_RCX, 64);
    kj_movi(KJ_RDX, SK_ONES);
    kj_shcl(5, KJ_RDX);
    kj_i8(4, KJ_RDX, 15);
    // w = -(f + ((f + 1) & 4) 2) g mod 2^4
    kj_lea(KJ_RAX, KJ_R8, 1);
    kj_i8(4, KJ_RAX, 4);
    kj_rr(KJ_OADD, KJ_RAX, KJ_RAX);
    kj_rr(KJ_OADD, KJ_RAX, KJ_R8);
    kj_neg(KJ_RAX);
    xj_imul(KJ_RAX, KJ_R8 + 1);
    kj_rr(KJ_OAND, KJ_RAX, KJ_RDX);
    kj_patch(upd);
    // g += f w, q += u w, r += v w
    kj_rr(KJ_OMOV, KJ_RDX, KJ_R8);
    xj_imul(KJ_RDX, KJ_RAX);
    kj_rr(KJ_OADD, KJ_R8 + 1, KJ_RDX);
    kj_rr(KJ_OMOV, KJ_RDX, KJ_R8 + 2);
    xj_imul(KJ_RDX, KJ_RAX);
    kj_rr(KJ_OADD, KJ_R12, KJ_RDX);
    kj_rr(KJ_OMOV, KJ_RDX, KJ_R8 + 3);
    xj_imul(KJ_RDX, KJ_RAX);
    kj_rr(KJ_OADD, KJ_R13, KJ_RDX);
    xj_asm_jmp32(top);
    kj_patch(done);
    kj_m(KJ_OMOV, KJ_R14, KJ_RSP, KJ_IETA);
    kj_movi(KJ_RSI, KJ_M62);
    // (f, g): cf r8:r9, cg r14:r15 (u v q r in r10..r13)
    let i = 0;
    while i < 5 fuel 5 {
        let fi = KJ_IF + 8 * i;
        let gi = KJ_IG + 8 * i;
        kj_imac(KJ_R8, KJ_R8 + 1, KJ_R8 + 2, fi, i == 0);
        kj_imac(KJ_R8, KJ_R8 + 1, KJ_R8 + 3, gi, 0);
        kj_imac(KJ_R14, KJ_R15, KJ_R12, fi, i == 0);
        kj_imac(KJ_R14, KJ_R15, KJ_R13, gi, 0);
        if i > 0 {
            kj_istm(KJ_IF + 8 * (i - 1), KJ_R8);
            kj_istm(KJ_IG + 8 * (i - 1), KJ_R14);
        }
        kj_ishr(KJ_R8, KJ_R8 + 1);
        kj_ishr(KJ_R14, KJ_R15);
        i = i + 1;
    }
    kj_m(KJ_OMOV, KJ_R8, KJ_RSP, KJ_IF + 32);
    kj_m(KJ_OMOV, KJ_R14, KJ_RSP, KJ_IG + 32);
    // (d, e): md rbp, me rdi from the signs of d and e
    kj_m(KJ_OMOV + 2, KJ_RBP, KJ_RSP, KJ_ID + 32);
    kj_sh(7, KJ_RBP, 63);
    kj_m(KJ_OMOV + 2, KJ_RDI, KJ_RSP, KJ_IE + 32);
    kj_sh(7, KJ_RDI, 63);
    kj_rr(KJ_OMOV, KJ_RBX, KJ_R8 + 2);
    kj_rr(KJ_OAND, KJ_RBX, KJ_RBP);
    kj_rr(KJ_OMOV, KJ_RCX, KJ_R8 + 3);
    kj_rr(KJ_OAND, KJ_RCX, KJ_RDI);
    kj_rr(KJ_OADD, KJ_RBX, KJ_RCX);
    kj_rr(KJ_OAND, KJ_RBP, KJ_R12);
    kj_rr(KJ_OAND, KJ_RDI, KJ_R13);
    kj_rr(KJ_OADD, KJ_RDI, KJ_RBP);
    kj_rr(KJ_OMOV, KJ_RBP, KJ_RBX);
    i = 0;
    while i < 5 fuel 5 {
        let di = KJ_ID + 8 * i;
        let ei = KJ_IE + 8 * i;
        kj_imac(KJ_R8, KJ_R8 + 1, KJ_R8 + 2, di, i == 0);
        kj_imac(KJ_R8, KJ_R8 + 1, KJ_R8 + 3, ei, 0);
        kj_imac(KJ_R14, KJ_R15, KJ_R12, di, i == 0);
        kj_imac(KJ_R14, KJ_R15, KJ_R13, ei, 0);
        if i == 0 {
            // md -= (minv cd + md) & M62, me likewise
            kj_movi(KJ_RBX, kj_minv(which));
            xj_imul(KJ_RBX, KJ_R8);
            kj_rr(KJ_OADD, KJ_RBX, KJ_RBP);
            kj_rr(KJ_OAND, KJ_RBX, KJ_RSI);
            kj_rr(KJ_OSUB, KJ_RBP, KJ_RBX);
            kj_movi(KJ_RBX, kj_minv(which));
            xj_imul(KJ_RBX, KJ_R14);
            kj_rr(KJ_OADD, KJ_RBX, KJ_RDI);
            kj_rr(KJ_OAND, KJ_RBX, KJ_RSI);
            kj_rr(KJ_OSUB, KJ_RDI, KJ_RBX);
        }
        let ml = kj_ml(which, i);
        if ml != 0 {
            kj_movi(KJ_RBX, ml);
            kj_rr(KJ_OMOV, KJ_RAX, KJ_RBX);
            kj_imul1(KJ_RBP);
            kj_rr(KJ_OADD, KJ_R8, KJ_RAX);
            kj_rr(KJ_OADC, KJ_R8 + 1, KJ_RDX);
            kj_rr(KJ_OMOV, KJ_RAX, KJ_RBX);
            kj_imul1(KJ_RDI);
            kj_rr(KJ_OADD, KJ_R14, KJ_RAX);
            kj_rr(KJ_OADC, KJ_R15, KJ_RDX);
        }
        if i > 0 {
            kj_istm(di - 8, KJ_R8);
            kj_istm(ei - 8, KJ_R14);
        }
        kj_ishr(KJ_R8, KJ_R8 + 1);
        kj_ishr(KJ_R14, KJ_R15);
        i = i + 1;
    }
    kj_m(KJ_OMOV, KJ_R8, KJ_RSP, KJ_ID + 32);
    return kj_m(KJ_OMOV, KJ_R14, KJ_RSP, KJ_IE + 32);
}

// r8..r12 += m & rax (limbwise), through rdx.
fn kj_iaddm(which: u64) -> u64 {
    let i = 0;
    while i < 5 fuel 5 {
        let ml = kj_ml(which, i);
        if ml != 0 {
            kj_movi(KJ_RDX, ml);
            kj_rr(KJ_OAND, KJ_RDX, KJ_RAX);
            kj_rr(KJ_OADD, KJ_R8 + i, KJ_RDX);
        }
        i = i + 1;
    }
    return 0;
}

// r9..r12 += carries of r8..r11 (>> 62, arithmetic), the low limbs masked
// by rsi, through rdx.
fn kj_icarry() -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        kj_rr(KJ_OMOV, KJ_RDX, KJ_R8 + i);
        kj_sh(7, KJ_RDX, 62);
        kj_rr(KJ_OADD, KJ_R8 + i + 1, KJ_RDX);
        kj_rr(KJ_OAND, KJ_R8 + i, KJ_RSI);
        i = i + 1;
    }
    return 0;
}

// The inversion for modulus which (0 p, 1 n): a at [rsi], d to [rdi].
fn kj_gen_ibody(which: u64) -> u64 {
    kj_m(KJ_OMOV, KJ_RDI, KJ_RSP, KJ_IDST);
    let i = 0;
    while i < 4 fuel 4 {
        kj_m(KJ_OMOV + 2, KJ_R8 + i, KJ_RSI, 8 * i);
        i = i + 1;
    }
    kj_movi(KJ_RSI, KJ_M62);
    // g = a in 62-bit limbs
    kj_rr(KJ_OMOV, KJ_RAX, KJ_R8);
    kj_rr(KJ_OAND, KJ_RAX, KJ_RSI);
    kj_m(KJ_OMOV, KJ_RAX, KJ_RSP, KJ_IG);
    i = 1;
    while i < 4 fuel 3 {
        kj_rr(KJ_OMOV, KJ_RAX, KJ_R8 + i - 1);
        kj_shrdn(KJ_RAX, KJ_R8 + i, 64 - 2 * i);
        kj_rr(KJ_OAND, KJ_RAX, KJ_RSI);
        kj_m(KJ_OMOV, KJ_RAX, KJ_RSP, KJ_IG + 8 * i);
        i = i + 1;
    }
    kj_sh(5, KJ_R8 + 3, 56);
    kj_m(KJ_OMOV, KJ_R8 + 3, KJ_RSP, KJ_IG + 32);
    // f = m, d = 0, e = 1, eta = -1
    kj_zero(KJ_RDX);
    i = 0;
    while i < 5 fuel 5 {
        kj_movi(KJ_RAX, kj_ml(which, i));
        kj_m(KJ_OMOV, KJ_RAX, KJ_RSP, KJ_IF + 8 * i);
        kj_m(KJ_OMOV, KJ_RDX, KJ_RSP, KJ_ID + 8 * i);
        kj_m(KJ_OMOV, KJ_RDX, KJ_RSP, KJ_IE + 8 * i);
        i = i + 1;
    }
    kj_movi(KJ_RAX, 1);
    kj_m(KJ_OMOV, KJ_RAX, KJ_RSP, KJ_IE);
    kj_movi(KJ_RAX, SK_ONES);
    kj_m(KJ_OMOV, KJ_RAX, KJ_RSP, KJ_IETA);
    // batches until g = 0
    let top = xj_pos;
    kj_ibatch(which);
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RSP, KJ_IG);
    i = 1;
    while i < 5 fuel 4 {
        kj_m(KJ_OOR + 2, KJ_RAX, KJ_RSP, KJ_IG + 8 * i);
        i = i + 1;
    }
    kj_jcc(KJ_CC_NZ, top);
    // d (in (-2m, m)) times the sign of f, into [0, m)
    i = 0;
    while i < 5 fuel 5 {
        kj_m(KJ_OMOV + 2, KJ_R8 + i, KJ_RSP, KJ_ID + 8 * i);
        i = i + 1;
    }
    kj_rr(KJ_OMOV, KJ_RAX, KJ_R12);
    kj_sh(7, KJ_RAX, 63);
    kj_iaddm(which);
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RSP, KJ_IF + 32);
    kj_sh(7, KJ_RAX, 63);
    i = 0;
    while i < 5 fuel 5 {
        kj_rr(KJ_OXOR, KJ_R8 + i, KJ_RAX);
        kj_rr(KJ_OSUB, KJ_R8 + i, KJ_RAX);
        i = i + 1;
    }
    kj_icarry();
    kj_rr(KJ_OMOV, KJ_RAX, KJ_R12);
    kj_sh(7, KJ_RAX, 63);
    kj_iaddm(which);
    kj_icarry();
    // back to four 64-bit words
    kj_rr(KJ_OMOV, KJ_RAX, KJ_R8 + 1);
    kj_sh(4, KJ_RAX, 62);
    kj_rr(KJ_OOR, KJ_R8, KJ_RAX);
    i = 1;
    while i < 4 fuel 3 {
        kj_rr(KJ_OMOV, KJ_RAX, KJ_R8 + i + 1);
        kj_sh(4, KJ_RAX, 62 - 2 * i);
        kj_sh(5, KJ_R8 + i, 2 * i);
        kj_rr(KJ_OOR, KJ_R8 + i, KJ_RAX);
        i = i + 1;
    }
    kj_m(KJ_OMOV + 2, KJ_RDI, KJ_RSP, KJ_IDST);
    i = 0;
    while i < 4 fuel 4 {
        kj_m(KJ_OMOV, KJ_R8 + i, KJ_RDI, 8 * i);
        i = i + 1;
    }
    return 0;
}

fn kj_gen_binv(base: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    xj_asm_subi64(KJ_RSP, KJ_IFRAME);
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RBX, kj_ds(KJ_W));
    kj_lea(KJ_RCX, KJ_RBX, kj_ds(KJ_PSL));
    kj_rr(KJ_OCMP, KJ_RAX, KJ_RCX);
    let isn = kj_jcc_fwd(KJ_CC_NZ);
    kj_gen_ibody(0);
    let end = kj_jmp_fwd();
    kj_patch(isn);
    kj_gen_ibody(1);
    kj_patch(end);
    xj_asm_addi64(KJ_RSP, KJ_IFRAME);
    kj_epilogue_bail();
    return at;
}

// rtab(&e, _): the R-table entry at slots e..e+4 from K6_ACC: X, beta X, Y,
// -Y, Z.
fn kj_gen_rtab(base: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    xj_asm_push(KJ_RDI);
    kj_mul(KJ_T, K6_ACC, K6_BETA);
    kj_canon(KJ_T);
    kj_sub(KJ_T + 1, K6_ZERO, K6_ACC + 1);
    xj_asm_pop(KJ_RDI);
    kj_copym(KJ_RDI, 0, KJ_RBX, kj_ds(K6_ACC));
    kj_copym(KJ_RDI, 32, KJ_RBX, kj_ds(KJ_T));
    kj_copym(KJ_RDI, 64, KJ_RBX, kj_ds(K6_ACC + 1));
    kj_copym(KJ_RDI, 96, KJ_RBX, kj_ds(KJ_T + 1));
    kj_copym(KJ_RDI, 128, KJ_RBX, kj_ds(K6_ACC + 2));
    kj_epilogue_bail();
    return at;
}

// rtab2(): the whole R table from K6_RP (affine R) with one Z for every
// entry (libsecp256k1's odd-multiples table with a global z). With 2R =
// (X, Y, C) in K6_RD, 2R is affine on the curve isomorphic under C, where
// R is P_0 = (x C^2, y C^3, 1); P_{i+1} = P_i + 2R by madd, Z_{i+1} = Z_i h_i
// (h_i kept in entry i's Z slot), and entry i (2i + 1) R is X_i (Z_7/Z_i)^2,
// Y_i (Z_7/Z_i)^3 with Z = C Z_7 for all i. Returns 0, or 1 when an
// addition had h = 0 (never: n is prime; the caller then builds the table
// one entry at a time).
fn kj_gen_rtab2(base: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    let ax = K6_ACC;
    let ay = K6_ACC + 1;
    let az = K6_ACC + 2;
    kj_copy(ax, K6_RP);
    kj_copy(ay, K6_RP + 1);
    kj_copy(az, K6_ONE);
    kj_dbl_acc();
    kj_copy(K6_RD, ax);
    kj_copy(K6_RD + 1, ay);
    kj_copy(K6_RD + 2, az);
    let zs = KJ_T + 11;
    let zs2 = KJ_T + 12;
    let zs3 = KJ_T + 13;
    let zg = KJ_T + 14;
    kj_sqr(zs2, K6_RD + 2);
    kj_mul(zs3, zs2, K6_RD + 2);
    kj_mul(ax, K6_RP, zs2);
    kj_mul(ay, K6_RP + 1, zs3);
    kj_copy(az, K6_ONE);
    let i = 0;
    while i < 8 fuel 8 {
        let e = K6_RTAB + 5 * i;
        kj_copy(e, ax);
        kj_copy(e + 2, ay);
        if i < 7 {
            kj_copy(KJ_T, K6_RD);
            kj_copy(KJ_T + 1, K6_RD + 1);
            kj_madd_zp(K6_ACC + 2);
            kj_copy(e + 4, KJ_T + 5);
        }
        i = i + 1;
    }
    kj_mul(zg, K6_RD + 2, az);
    kj_canon(zg);
    i = 0;
    while i < 7 fuel 7 {
        let e = K6_RTAB + 5 * (6 - i);
        if i == 0 {
            kj_copy(zs, e + 4);
        } else {
            kj_mul(zs, zs, e + 4);
        }
        kj_sqr(zs2, zs);
        kj_mul(zs3, zs2, zs);
        kj_mul(e, e, zs2);
        kj_mul(e + 2, e + 2, zs3);
        i = i + 1;
    }
    i = 0;
    while i < 8 fuel 8 {
        let e = K6_RTAB + 5 * i;
        kj_canon(e);
        kj_canon(e + 2);
        kj_mul(e + 1, e, K6_BETA);
        kj_canon(e + 1);
        kj_sub(e + 3, K6_ZERO, e + 2);
        kj_copy(e + 4, zg);
        i = i + 1;
    }
    kj_canon_n(K6_RD, 3);
    kj_canon_n(K6_ACC, 3);
    kj_epilogue_bail();
    return at;
}

// K6_ACC = 2 K6_ACC in place (kj_gen_dbl's formulas; each result slot is
// written after its last read).
fn kj_dbl_acc() -> u64 {
    let px = K6_ACC;
    let py = K6_ACC + 1;
    let pz = K6_ACC + 2;
    let s = KJ_T + 3;
    let l = KJ_T + 4;
    let t = KJ_T + 5;
    kj_mul(pz, py, pz);
    kj_sqr(s, py);
    kj_sqr(l, px);
    kj_halve(t, l, KJ_PSL);
    kj_movi(KJ_RBP, K6_C);
    kj_add(l, l, t);
    kj_mul(t, px, s);
    kj_sqr(px, l);
    kj_sub(px, px, t);
    kj_sub(px, px, t);
    kj_sqr(s, s);
    kj_sub(t, t, px);
    kj_mul(py, l, t);
    return kj_sub(py, py, s);
}

// shamir(&naf, top): k6_shamir's loop below digit position top, reading
// its wNAF digits from ec_naf (at &naf; stream j at 264 j) and the sign
// flips of the lambda halves (0 or 1, streams 0..3) from slot K6_SH + 1:
// for k = top - 1 down to 0, K6_ACC = 2 K6_ACC, then each nonzero digit's
// table point added (streams 0, 1 the affine G table, 2, 3 the R table,
// which kj_gen_rtab2 built with one Z, zg). The loop runs on the curve
// isomorphic under zg, where the R entries are affine and the G entries have
// Z = 1 / zg (madd with zs): K6_ACC (X, Y, Z) is (X zg^2, Y zg^3, Z) there,
// and back as (X, Y, Z zg) on exit and on a bail. K6_ACC is past infinity on
// entry. Then writes K6_ACC's affine x,
// y to slots K6_AX, K6_AY (K6_ACC stays Jacobian), unless slot K6_JF is
// nonzero (ec_recover_batch, which inverts every Z at once). Returns 0, or 1 +
// (4 k + j) for the first addition with h = 0 (a doubling or infinity:
// K6_ACC is as before it, and the tl0 code goes on from it). Slot K6_SH
// holds the position, the digit pointer and the stream, since the field
// calls take every register.
fn kj_gen_shamir(base: u64, o_binv: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    let sk = kj_ds(K6_SH);
    let sp = kj_ds(K6_SH) + 8;
    let sj = kj_ds(K6_SH) + 16;
    let sb = kj_ds(K6_SH) + 24;
    let fl = kj_ds(K6_SH + 1);
    kj_m(KJ_OMOV, KJ_RSI, KJ_RBX, sk);
    kj_m(KJ_OMOV, KJ_RDI, KJ_RBX, sb);
    let zgs = K6_RTAB + 4;
    kj_sqr(KJ_T + 12, zgs);
    kj_mul(K6_ACC, K6_ACC, KJ_T + 12);
    kj_mul(KJ_T + 12, KJ_T + 12, zgs);
    kj_mul(K6_ACC + 1, K6_ACC + 1, KJ_T + 12);
    let top = xj_pos;
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RBX, sk);
    kj_rr(KJ_OTEST, KJ_RAX, KJ_RAX);
    let done = kj_jcc_fwd(KJ_CC_Z);
    xj_asm_subi64(KJ_RAX, 1);
    kj_m(KJ_OMOV, KJ_RAX, KJ_RBX, sk);
    xj_asm_sh64(XJ_SHL, KJ_RAX, 3);
    kj_m(KJ_OADD + 2, KJ_RAX, KJ_RBX, sb);
    kj_m(KJ_OMOV, KJ_RAX, KJ_RBX, sp);
    kj_dbl_acc();
    let j = 0;
    while j < 4 fuel 4 {
        kj_m(KJ_OMOV + 2, KJ_RDX, KJ_RBX, sp);
        kj_m(KJ_OMOV + 2, KJ_RCX, KJ_RDX, 8 * 264 * j);
        kj_rr(KJ_OTEST, KJ_RCX, KJ_RCX);
        let skip = kj_jcc_fwd(KJ_CC_Z);
        kj_movi(KJ_RAX, j);
        kj_m(KJ_OMOV, KJ_RAX, KJ_RBX, sj);
        kj_rr(KJ_OMOV, KJ_RAX, KJ_RCX);
        kj_i8(4, KJ_RCX, 1);
        kj_m(KJ_OXOR + 2, KJ_RCX, KJ_RBX, fl + 8 * j);
        xj_asm_sh64(XJ_SHL, KJ_RCX, 5);
        xj_asm_sh64(XJ_SHR, KJ_RAX, 2);
        if j < 2 {
            // x (beta x for stream 1) at GTAB + 4 i, y or -y at + 2, + 3
            xj_asm_sh64(XJ_SHL, KJ_RAX, 7);
            kj_rr(KJ_OMOV, KJ_RSI, KJ_RAX);
            kj_rr(KJ_OADD, KJ_RSI, KJ_RBX);
            kj_rr(KJ_OADD, KJ_RCX, KJ_RSI);
            kj_copym(KJ_RBX, kj_ds(KJ_T), KJ_RSI, kj_ds(K6_GTAB + j));
            kj_copym(KJ_RBX, kj_ds(KJ_T + 1), KJ_RCX, kj_ds(K6_GTAB + 2));
            kj_madd_zs(zgs);
        } else {
            // X (beta X), Y or -Y at RTAB + 5 i, + 2 or + 3 (Z = zg)
            kj_movi(KJ_RDX, 160);
            xj_imul(KJ_RAX, KJ_RDX);
            kj_rr(KJ_OMOV, KJ_RSI, KJ_RAX);
            kj_rr(KJ_OADD, KJ_RSI, KJ_RBX);
            kj_rr(KJ_OADD, KJ_RCX, KJ_RSI);
            kj_copym(KJ_RBX, kj_ds(KJ_T), KJ_RSI, kj_ds(K6_RTAB + j - 2));
            kj_copym(KJ_RBX, kj_ds(KJ_T + 1), KJ_RCX, kj_ds(K6_RTAB + 2));
            kj_madd_zp(K6_ACC + 2);
        }
        kj_patch(skip);
        j = j + 1;
    }
    xj_asm_jmp32(top);
    // affine: zi = 1/Z (the binv entry), x = X zi^2, y = Y zi^3
    kj_patch(done);
    kj_mul(K6_ACC + 2, K6_ACC + 2, zgs);
    kj_canon_n(K6_ACC, 3);
    // K6_JF set: K6_ACC stays Jacobian, no inversion here
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RBX, kj_ds(K6_JF));
    kj_rr(KJ_OTEST, KJ_RAX, KJ_RAX);
    let jac = kj_jcc_fwd(KJ_CC_NZ);
    let zi = KJ_T;
    let zi2 = KJ_T + 1;
    kj_lea(KJ_RAX, KJ_RBX, kj_ds(KJ_PSL));
    kj_m(KJ_OMOV, KJ_RAX, KJ_RBX, kj_ds(KJ_W));
    kj_lea(KJ_RDI, KJ_RBX, kj_ds(zi));
    kj_lea(KJ_RSI, KJ_RBX, kj_ds(K6_ACC + 2));
    xj_asm_call32(o_binv);
    kj_sqr(zi2, zi);
    kj_mul(K6_AX, K6_ACC, zi2);
    kj_mul(zi2, zi2, zi);
    kj_mul(K6_AY, K6_ACC + 1, zi2);
    kj_canon(K6_AX);
    kj_canon(K6_AY);
    kj_zero(KJ_RAX);
    let out = kj_jmp_fwd();
    kj_patch(jac);
    kj_zero(KJ_RAX);
    let out2 = kj_jmp_fwd();
    kj_land_epi();
    kj_mul(K6_ACC + 2, K6_ACC + 2, zgs);
    kj_canon_n(K6_ACC, 3);
    kj_m(KJ_OMOV + 2, KJ_RAX, KJ_RBX, sk);
    xj_asm_sh64(XJ_SHL, KJ_RAX, 2);
    kj_m(KJ_OOR + 2, KJ_RAX, KJ_RBX, sj);
    xj_asm_addi64(KJ_RAX, 1);
    kj_patch(out);
    kj_patch(out2);
    kj_epilogue_tail();
    return at;
}

// mul(&d, &a), &b in the argument word: the subroutine at sub.
fn kj_gen_mulentry(base: u64, sub: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    kj_m(KJ_OMOV + 2, KJ_RCX, KJ_RBX, kj_ds(KJ_W));
    xj_asm_call32(sub);
    kj_epilogue_bail();
    return at;
}

// sqrn(&d, &a): d = a^2, then k - 1 squarings in place (k in the count
// word, consumed).
fn kj_gen_sqrn(base: u64) -> u64 {
    let at = xj_pos;
    kj_prologue(base);
    xj_asm_call32(kj_off_sqr);
    xj_asm_dec64_m(KJ_RBX, kj_ds(KJ_W) + 8);
    let done = kj_jcc_fwd(KJ_CC_Z);
    kj_rr(KJ_OMOV, KJ_RSI, KJ_RDI);
    let top = xj_pos;
    xj_asm_call32(kj_off_sqr);
    xj_asm_dec64_m(KJ_RBX, kj_ds(KJ_W) + 8);
    kj_jcc(KJ_CC_NZ, top);
    kj_patch(done);
    kj_canon_m(KJ_RDI, 0);
    kj_epilogue_bail();
    return at;
}

// The address of ec_naf (the 8 bytes after ec_naf_at), checked as kj_find
// checks k6v's; else 0.
fn kj_find_naf() -> u64 {
    let at = bufaddr(ec_naf_at);
    let s0 = ec_naf[0];
    let s1 = ec_naf[1055];
    ec_naf[0] = 0x5ec9256b1a7e0011;
    ec_naf[1055] = 0x0123456789abcd11;
    let ok = 0;
    if kj_word(at, 0) == 0x5ec9256b1a7e0011 && kj_word(at, 1055) == 0x0123456789abcd11 {
        ok = 1;
    }
    ec_naf[0] = s0;
    ec_naf[1055] = s1;
    if ok == 1 {
        return at + 8;
    }
    return 0;
}

// Word i of the u64 array that follows the 8-byte anchor buffer at at.
@trusted("raw load of word i of the global u64 array tl0c lays out right after the 8-byte anchor buffer at at (k6v_at, k6n_at or ec_naf_at), i below that array's length; kj_find and kj_find_naf trust the address only when the patterns they wrote through the array read back") fn kj_word(at: u64, i: u64) -> u64 { return load64(at + 8 + 8 * i); }

// The address of k6v (k6n for which 1): the 8 bytes after its anchor
// buffer, when a pattern written through the array reads back there at
// both ends; else 0.
fn kj_find(which: u64) -> u64 {
    let at = bufaddr(k6v_at);
    let n = K6_WORDS;
    if which == 1 {
        at = bufaddr(k6n_at);
        n = K6N_WORDS;
    }
    let s0 = k6v[0];
    let s1 = k6v[K6_WORDS - 1];
    if which == 1 {
        s0 = k6n[0];
        s1 = k6n[K6N_WORDS - 1];
    }
    let ok = 1;
    let k = 0;
    while k < 2 fuel 2 {
        let p0 = 0x5ec9256b1a7e0000 + k;
        let p1 = 0x0123456789abcdef ^ k;
        kj_find_set(which, p0, p1);
        if kj_word(at, 0) != p0 || kj_word(at, n - 1) != p1 {
            ok = 0;
        }
        k = k + 1;
    }
    kj_find_set(which, s0, s1);
    if ok == 0 {
        return 0;
    }
    return wadd(at, 8);
}

// The first and last words of k6v (k6n for which 1) = x0, x1.
fn kj_find_set(which: u64, x0: u64, x1: u64) -> u64 {
    if which == 1 {
        k6n[0] = x0;
        k6n[K6N_WORDS - 1] = x1;
    } else {
        k6v[0] = x0;
        k6v[K6_WORDS - 1] = x1;
    }
    return 0;
}

// 1 when cpuid leaf 7 has BMI2 (ebx bit 8) and ADX (ebx bit 19), unless
// kj_adx_off asks for the plain mul forms (the tests run both).
fn kj_have_adx() -> u64 {
    if kj_adx_off == 1 {
        return 0;
    }
    let f = xjn_probe_build();
    let buf = rt_alloc(16);
    kj_cpuid(f, 0, buf);
    if xjn_get32(buf) < 7 {
        return 0;
    }
    kj_cpuid(f, 7, buf);
    let b = xjn_get32(buf + 4);
    if ((b >> 8) & 1) == 1 && ((b >> 19) & 1) == 1 {
        return 1;
    }
    return 0;
}

// cpuid(leaf) into the 16 bytes at buf (eax, ebx, ecx, edx).
@modifies_assumed("x86_jit.tl's CPUID and XGETBV probe pages store only through their arguments (tests/jit_stores)") @trusted("CPUID probe: f is x86_jit.tl's probe page (xjn_probe_build), which call2 runs to write cpuid(leaf)'s eax..edx to the 16 bytes at buf") @span(buf, 16) fn kj_cpuid(f: u64, leaf: u64, buf: u64) -> u64 {
    // wasm has no cpuid (and no JIT): no features
    if TL_WASM != 0 {
        return 0;
    }
    return call2(f, leaf, buf);
}

// ---- 8-lane AVX-512 IFMA recovery engine ----
//
// kv_build() builds, when cpuid has AVX-512 F/BW/VL and IFMA and TL_IFMA
// is not 0, one function f(kv) that runs u1 G + u2 R for eight signatures
// at once (secp256k1.tl's ec_recover_batch fills kv and reads it back).
// Field elements are 5 x 52-bit limbs, one zmm per limb, lane l of each
// qword; a slot is 5 rows of 64 bytes (320 bytes). Every value is kept
// normalized: limbs 0..3 below 2^52, limb 4 below 2^48 + 2^8 (value below
// 2p), as vpmadd52luq/huq read only the low 52 bits of each operand.
//   mul / sqr   [r8] = [r9] [r10] / [r9]^2: the 10 product columns in two
//               accumulator sets (lo, hi), columns 5..9 folded by
//               2^260 = 0x1000003D10 mod p (each split at bit 52 first, so
//               no serial carry), then the bits from 2^256 up folded by
//               0x1000003D1 into limbs 0 and 1 and one carry chain
//   lc          d = sum c_i a_i + K p (small c_i, K = 2 x the negative
//               coefficients so every limb stays positive), the top bits
//               folded before one carry chain, all inline
//   dbl         ACC = 2 ACC (a = 0: 3M + 4S)
//   madd        [r14] = ACC + (PX, PY) affine (8M + 3S); H = U - X1 left
//               in KV_T + 4. Z3 = Z1 H, so an addition with H = 0 (equal
//               or opposite points) leaves Z = 0 from there on: the caller
//               sends every lane whose final Z is 0 to the scalar code.
// R's table: 2R = D, then R, 3R, ..., 31R by mixed additions of D on the
// curve isomorphic by Z(D), every entry brought to the last entry's Z
// (products of the H), so with ZR = Z15 Z(D) the 16 entries are affine on
// the curve isomorphic by ZR (x, beta x, y each). G's table (512 odd
// multiples, built once) is affine on the true curve; each G addition
// multiplies its x by ZR^2 and y by ZR^3 first, and the result's Z is
// multiplied by ZR at the end.
// Scalars: the four GLV halves (below 2^128; odd, or plus 1 when even) in
// odd signed digits, fixed windows: w = 5 for b1 R and b2 lambda R (26
// digits, at bits 5i), w = 10 for a1 G and a2 lambda G (13 digits, at bits
// 10i), so all eight lanes take the same steps: the top R digits, then 25
// times 5 doublings, the two R additions, and at even positions the two G
// additions. A half that was even is corrected by a masked addition of
// minus its point at the end. A digit's table entry comes by vpgatherqq
// from per-lane offsets in its record (80 bytes: 8 offsets, the lanes to
// negate, the lanes to merge), negation by a masked 2p - y.
// Layout of kv (KV_MAP bytes, mmap'd, so 64-byte aligned):

// (the KV_* constants are in secp256k1.tl)

var kv_page: u64;
var kv_entry: u64;
var kv_off_mul: u64;
var kv_off_sqr: u64;
var kv_off_dbl: u64;
var kv_off_madd: u64;
var kv_off_add: [u64; 4];   // R x, R beta x, G x, G beta x
var kv_off_sqrn: u64;
var kv_off_nmul: u64;
var kv_off_split: u64;
var kv_off_prep: u64;
var kv_sqrt_entry: u64;
var kv_inv_entry: [u64; 4];  // ninv pre, post, zinv pre, post
var kv_ok: u64;             // 0 unknown, 1 IFMA there, 2 not
var kv_off: u64;            // 1: never build (TL_IFMA=0, or a test)
var kv_envk: [u8; 16] = "TL_IFMA=0";
const KV_ENVCAP = 262144;   // bytes of /proc/self/environ kv_env_off reads
var kv_envp: [u8; 24] = "/proc/self/environ";
var kv_jm_names: [u8; 192] = "secp_v8_mul secp_v8_sqr secp_v8_dbl secp_v8_madd secp_v8_add secp_v8_sqrn secp_v8_nmul secp_v8_split secp_v8_prep secp_v8_main secp_v8_sqrt secp_v8_ninv secp_v8_zinv";

@pre(s < 1024)
fn kv_s(s: u64) -> u64 {
    return (KJ_RDI << 32) | (s * KV_SL);
}

fn kv_ob(o: u64) -> u64 {
    return o >> 32;
}

fn kv_od(o: u64, i: u64) -> u64 {
    return (o & 4294967295) + 64 * i;
}

fn kv_ldz(z: u64, o: u64, i: u64) -> u64 {
    return xjk_vmovdqu64_load(z, kv_ob(o), kv_od(o, i));
}

fn kv_stz(o: u64, i: u64, z: u64) -> u64 {
    return xjk_vmovdqu64_store_k(kv_ob(o), kv_od(o, i), z, 0);
}

fn kv_copy(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < 5 fuel 5 {
        kv_ldz(i, s, i);
        kv_stz(d, i, i);
        i = i + 1;
    }
    return 0;
}

fn kv_zero(z: u64) -> u64 {
    return xjz_rrr(1, 0xef, z, z, z);
}

fn kv_m52(z: u64) -> u64 {
    return xjz_vpandq_bc(z, z, KJ_RDI, KV_CST);
}

// The product column k's register: zmm10 + k, column 9 in zmm27.
fn kv_t(k: u64) -> u64 {
    if k == 9 {
        return 27;
    }
    return 10 + k;
}

// zmm z..z+4 normalized: bits from 2^256 up folded into limb 0, one carry
// chain.
fn kv_norm(z: u64) -> u64 {
    xjz_vpsrlq(28, z + 4, 48);
    xjz_vpandq_bc(z + 4, z + 4, KJ_RDI, KV_CST + 8);
    xjz_madd52lo_bc(z, 28, KJ_RDI, KV_CST + 16);
    let i = 0;
    while i < 4 fuel 4 {
        xjz_vpsrlq(28, z + i, 52);
        kv_m52(z + i);
        xjz_vpaddq(z + i + 1, z + i + 1, 28);
        i = i + 1;
    }
    return 0;
}

// mul (sq 0) or sqr (sq 1): [r8] = [r9] [r10] (or [r9]^2).
fn kv_gen_mul(sq: u64) -> u64 {
    let off = xj_pos;
    let i = 0;
    while i < 5 fuel 5 {
        xjk_vmovdqu64_load(i, 9, 64 * i);
        i = i + 1;
    }
    kv_mul_core(sq);
    i = 0;
    while i < 5 fuel 5 {
        xjk_vmovdqu64_store_k(8, 64 * i, 10 + i, 0);
        i = i + 1;
    }
    xj_asm_ret();
    return off;
}

// The product of zmm0..4 and [r10] (sq 0) or the square of zmm0..4 (sq 1)
// into zmm10..14, normalized; clobbers zmm10..29.
fn kv_mul_core(sq: u64) -> u64 {
    let i = 0;
    let z = 10;
    while z < 28 fuel 18 {
        kv_zero(z);
        z = z + 1;
    }
    if sq == 0 {
        let j = 0;
        while j < 5 fuel 5 {
            i = 0;
            while i < 5 fuel 5 {
                xjz_madd52lo_m(10 + i + j, i, 10, 64 * j);
                xjz_madd52hi_m(19 + i + j, i, 10, 64 * j);
                i = i + 1;
            }
            j = j + 1;
        }
    } else {
        i = 0;
        while i < 5 fuel 5 {
            let j = i + 1;
            while j < 5 fuel 5 {
                xjz_madd52lo(10 + i + j, i, j);
                xjz_madd52hi(19 + i + j, i, j);
                j = j + 1;
            }
            i = i + 1;
        }
    }
    let k = 1;
    while k < 9 fuel 8 {
        xjz_vpaddq(10 + k, 10 + k, 18 + k);
        k = k + 1;
    }
    if sq == 1 {
        k = 1;
        while k < 9 fuel 8 {
            xjz_vpaddq(10 + k, 10 + k, 10 + k);
            k = k + 1;
        }
        i = 0;
        while i < 5 fuel 5 {
            xjz_madd52lo(kv_t(2 * i), i, i);
            xjz_madd52hi(kv_t(2 * i + 1), i, i);
            i = i + 1;
        }
    }
    // columns 5..9: low 52 bits l and the rest h; l R into columns k - 5
    // and k - 4, h R into k - 4 (column 5 anew in zmm29)
    kv_zero(29);
    k = 5;
    while k < 10 fuel 5 {
        let hi = 29;
        if k < 9 {
            hi = kv_t(k - 4);
        }
        xjz_vpsrlq(28, kv_t(k), 52);
        kv_m52(kv_t(k));
        xjz_madd52lo_bc(kv_t(k - 5), kv_t(k), KJ_RDI, KV_CST + 24);
        xjz_madd52hi_bc(hi, kv_t(k), KJ_RDI, KV_CST + 24);
        xjz_madd52lo_bc(hi, 28, KJ_RDI, KV_CST + 24);
        k = k + 1;
    }
    // the bits from 2^256 up: t4 >> 48 and column 5 times 16
    xjz_vpsrlq(28, 14, 48);
    xjz_vpandq_bc(14, 14, KJ_RDI, KV_CST + 8);
    xjz_vpsllq(29, 29, 4);
    xjz_vpaddq(28, 28, 29);
    xjz_madd52lo_bc(10, 28, KJ_RDI, KV_CST + 16);
    xjz_madd52hi_bc(11, 28, KJ_RDI, KV_CST + 16);
    i = 0;
    while i < 4 fuel 4 {
        xjz_vpsrlq(28, 10 + i, 52);
        kv_m52(10 + i);
        xjz_vpaddq(11 + i, 11 + i, 28);
        i = i + 1;
    }
    return 0;
}

// sqrn: [r8] = [r9]^(2^r11), r11 >= 1, the value in zmm0..4 throughout.
fn kv_gen_sqrn() -> u64 {
    let off = xj_pos;
    let i = 0;
    while i < 5 fuel 5 {
        xjk_vmovdqu64_load(i, 9, 64 * i);
        i = i + 1;
    }
    let top = xj_pos;
    kv_mul_core(1);
    i = 0;
    while i < 5 fuel 5 {
        xjz_mov(i, 10 + i);
        i = i + 1;
    }
    xj_asm_subi64(11, 1);
    kj_jcc(KJ_CC_NZ, top);
    i = 0;
    while i < 5 fuel 5 {
        xjk_vmovdqu64_store_k(8, 64 * i, i, 0);
        i = i + 1;
    }
    xj_asm_ret();
    return off;
}

fn kv_args(d: u64, a: u64, b: u64) -> u64 {
    kj_lea(8, kv_ob(d), kv_od(d, 0));
    kj_lea(9, kv_ob(a), kv_od(a, 0));
    return kj_lea(10, kv_ob(b), kv_od(b, 0));
}

fn kv_mul(d: u64, a: u64, b: u64) -> u64 {
    kv_args(d, a, b);
    return xj_asm_call32(kv_off_mul);
}

fn kv_sqr(d: u64, a: u64) -> u64 {
    kv_args(d, a, a);
    return xj_asm_call32(kv_off_sqr);
}

// One term c a of kv_lc into zmm0..4: c = magnitude | 256 when negative.
fn kv_term(a: u64, c: u64) -> u64 {
    if c == 0 {
        return 0;
    }
    let m = c & 255;
    let neg = c >> 8;
    let i = 0;
    while i < 5 fuel 5 {
        if m == 1 {
            if neg == 1 {
                xjz_vpsubq_m(i, i, kv_ob(a), kv_od(a, i));
            } else {
                xjz_vpaddq_m(i, i, kv_ob(a), kv_od(a, i));
            }
        } else {
            kv_ldz(28, a, i);
            if m == 3 {
                xjz_vpsllq(29, 28, 1);
                xjz_vpaddq(28, 28, 29);
            } else {
                let s = 1;
                if m == 4 {
                    s = 2;
                }
                if m == 8 {
                    s = 3;
                }
                xjz_vpsllq(28, 28, s);
            }
            if neg == 1 {
                xjz_vpsubq(i, i, 28);
            } else {
                xjz_vpaddq(i, i, 28);
            }
        }
        i = i + 1;
    }
    return 0;
}

// d = c1 a1 + c2 a2 + c3 a3 + K p (slot kp holds K p), normalized.
fn kv_lc(d: u64, a1: u64, c1: u64, a2: u64, c2: u64, a3: u64, c3: u64, kp: u64) -> u64 {
    let i = 0;
    while i < 5 fuel 5 {
        kv_ldz(i, kv_s(kp), i);
        i = i + 1;
    }
    kv_term(a1, c1);
    kv_term(a2, c2);
    kv_term(a3, c3);
    kv_norm(0);
    i = 0;
    while i < 5 fuel 5 {
        kv_stz(d, i, i);
        i = i + 1;
    }
    return 0;
}

// dbl: ACC = 2 ACC in place. A = Y^2, B = X A, C = X^2, M = 3C,
// X3 = M^2 - 8B, Y3 = M (4B - X3) - 8 A^2, Z3 = 2Y Z.
fn kv_gen_dbl() -> u64 {
    let off = xj_pos;
    let a = kv_s(KV_T);
    let b = kv_s(KV_T + 1);
    let c = kv_s(KV_T + 2);
    let y2 = kv_s(KV_T + 3);
    let m = kv_s(KV_T + 4);
    let d = kv_s(KV_T + 5);
    let t = kv_s(KV_T + 6);
    let f = kv_s(KV_T + 7);
    let e = kv_s(KV_T + 8);
    let x = kv_s(KV_AX);
    let y = kv_s(KV_AY);
    let z = kv_s(KV_AZ);
    kv_sqr(a, y);
    kv_mul(b, x, a);
    kv_sqr(c, x);
    kv_lc(y2, y, 2, 0, 0, 0, 0, KV_KP0);
    kv_mul(z, y2, z);
    kv_lc(m, c, 3, 0, 0, 0, 0, KV_KP0);
    kv_sqr(d, m);
    kv_lc(x, d, 1, b, 256 | 8, 0, 0, KV_KP16);
    kv_lc(t, b, 4, x, 256 | 1, 0, 0, KV_KP2);
    kv_mul(f, m, t);
    kv_sqr(e, a);
    kv_lc(y, f, 1, e, 256 | 8, 0, 0, KV_KP16);
    xj_asm_ret();
    return off;
}

// madd: [r14] = ACC + (PX, PY) (madd-2004-hmv): T1 = Z1^2, T2 = T1 Z1,
// U = T1 x2, S = T2 y2, H = U - X1, R = S - Y1, Z3 = Z1 H, H2 = H^2,
// H3 = H2 H, T = X1 H2, X3 = R^2 - H3 - 2T, Y3 = R (T - X3) - Y1 H3.
// The output may be ACC itself.
fn kv_gen_madd() -> u64 {
    let off = xj_pos;
    let t1 = kv_s(KV_T);
    let t2 = kv_s(KV_T + 1);
    let u = kv_s(KV_T + 2);
    let s = kv_s(KV_T + 3);
    let h = kv_s(KV_T + 4);
    let r = kv_s(KV_T + 5);
    let h2 = kv_s(KV_T + 6);
    let h3 = kv_s(KV_T + 7);
    let t = kv_s(KV_T + 8);
    let r2 = kv_s(KV_T + 9);
    let w = kv_s(KV_T + 10);
    let ya = kv_s(KV_T + 11);
    let yb = kv_s(KV_T + 12);
    let x1 = kv_s(KV_AX);
    let y1 = kv_s(KV_AY);
    let z1 = kv_s(KV_AZ);
    let ox = (KJ_R14 << 32);
    let oy = (KJ_R14 << 32) | KV_SL;
    let oz = (KJ_R14 << 32) | (2 * KV_SL);
    kv_sqr(t1, z1);
    kv_mul(t2, t1, z1);
    kv_mul(u, t1, kv_s(KV_PX));
    kv_mul(s, t2, kv_s(KV_PY));
    kv_lc(h, u, 1, x1, 256 | 1, 0, 0, KV_KP2);
    kv_lc(r, s, 1, y1, 256 | 1, 0, 0, KV_KP2);
    kv_mul(oz, z1, h);
    kv_sqr(h2, h);
    kv_mul(h3, h2, h);
    kv_mul(t, x1, h2);
    kv_sqr(r2, r);
    kv_lc(ox, r2, 1, h3, 256 | 1, t, 256 | 2, KV_KP6);
    kv_lc(w, t, 1, ox, 256 | 1, 0, 0, KV_KP2);
    kv_mul(ya, r, w);
    kv_mul(yb, y1, h3);
    kv_lc(oy, ya, 1, yb, 256 | 1, 0, 0, KV_KP2);
    xj_asm_ret();
    return off;
}

// The gathers of record [r12] into slots px, py: from R's table (g 0) or
// G's (g 1), column col (0 x, 1 beta x); y negated in the lanes the
// record's word 8 marks.
fn kv_gather(g: u64, col: u64, px: u64, py: u64) -> u64 {
    xjk_vmovdqu64_load(31, KJ_R12, 0);
    xjk_kmovw_load(2, KJ_R12, 64);
    let i = 0;
    while i < 10 fuel 10 {
        let k = 4 + i % 4;
        if i % 5 == 4 {
            k = 1;
        }
        let l = i % 5;
        let disp = KV_RT * KV_SL + 64 * l;
        if g == 1 {
            disp = KV_GT + 8 * l;
        }
        if i < 5 {
            if g == 1 {
                disp = disp + 40 * col;
            } else {
                disp = disp + KV_SL * col;
            }
        } else if g == 1 {
            disp = disp + 80;
        } else {
            disp = disp + 2 * KV_SL;
        }
        xjk_kxnorw(k, k, k);
        xjk_vpgatherqq(i, k, KJ_RDI, 31, disp);
        i = i + 1;
    }
    i = 0;
    while i < 5 fuel 5 {
        kv_stz(px, i, i);
        kv_stz(py, i, 5 + i);
        kv_ldz(10 + i, kv_s(KV_KP2), i);
        xjz_vpsubq(10 + i, 10 + i, 5 + i);
        i = i + 1;
    }
    kv_norm(10);
    i = 0;
    while i < 5 fuel 5 {
        xjk_vmovdqu64_store_k(kv_ob(py), kv_od(py, i), 10 + i, 2);
        i = i + 1;
    }
    return 0;
}

// An addition subroutine: gather (g, col) into PX, PY, for G scale by
// ZR^2 and ZR^3, madd into [r14], next record.
fn kv_gen_add(g: u64, col: u64) -> u64 {
    let off = xj_pos;
    kv_gather(g, col, kv_s(KV_PX), kv_s(KV_PY));
    if g == 1 {
        kv_mul(kv_s(KV_PX), kv_s(KV_PX), kv_s(KV_ZR2));
        kv_mul(kv_s(KV_PY), kv_s(KV_PY), kv_s(KV_ZR3));
    }
    xj_asm_call32(kv_off_madd);
    xj_asm_addi64(KJ_R12, 80);
    xj_asm_ret();
    return off;
}

@pre(j < 32 && c < 3)
fn kv_rt(j: u64, c: u64) -> u64 {
    return kv_s(KV_RT + 3 * j + c);
}

// The entry f(kv).
fn kv_gen_main() -> u64 {
    let off = xj_pos;
    let i = 0;
    while i < 6 fuel 6 {
        xj_asm_push(xj_hexv(kj_saved[i]));
        i = i + 1;
    }
    kj_rr(KJ_OMOV, KJ_R15, KJ_RSI);
    xj_asm_call32(kv_off_prep);
    kj_lea(KJ_R12, KJ_RDI, KV_REC);
    kj_lea(KJ_R14, KJ_RDI, 0);
    let ax = kv_s(KV_AX);
    let ay = kv_s(KV_AY);
    let az = kv_s(KV_AZ);
    // D = 2R; R and D on the curve isomorphic by Z(D)
    kv_copy(ax, kv_s(KV_RX));
    kv_copy(ay, kv_s(KV_RY));
    kv_copy(az, kv_s(KV_ONE));
    xj_asm_call32(kv_off_dbl);
    kv_copy(kv_s(KV_PX), ax);
    kv_copy(kv_s(KV_PY), ay);
    kv_copy(kv_s(KV_Z2), az);
    kv_sqr(kv_s(KV_ZZ), kv_s(KV_Z2));
    kv_mul(kv_s(KV_ZZZ), kv_s(KV_ZZ), kv_s(KV_Z2));
    kv_mul(ax, kv_s(KV_RX), kv_s(KV_ZZ));
    kv_mul(ay, kv_s(KV_RY), kv_s(KV_ZZZ));
    kv_copy(az, kv_s(KV_ONE));
    kv_copy(kv_rt(0, 0), ax);
    kv_copy(kv_rt(0, 2), ay);
    let j = 1;
    while j < 16 fuel 15 {
        xj_asm_call32(kv_off_madd);
        kv_copy(kv_s(KV_HS + j), kv_s(KV_T + 4));
        kv_copy(kv_rt(j, 0), ax);
        kv_copy(kv_rt(j, 2), ay);
        j = j + 1;
    }
    // every entry to Z15: entry j times s = H15 ... H(j+1)
    let s = kv_s(KV_S);
    kv_copy(s, kv_s(KV_HS + 15));
    j = 15;
    while j > 0 fuel 15 {
        j = j - 1;
        if j < 14 {
            kv_mul(s, s, kv_s(KV_HS + j + 1));
        }
        kv_sqr(kv_s(KV_S2), s);
        kv_mul(kv_s(KV_S3), kv_s(KV_S2), s);
        kv_mul(kv_rt(j, 0), kv_rt(j, 0), kv_s(KV_S2));
        kv_mul(kv_rt(j, 2), kv_rt(j, 2), kv_s(KV_S3));
    }
    kv_mul(kv_s(KV_ZR), az, kv_s(KV_Z2));
    kv_sqr(kv_s(KV_ZR2), kv_s(KV_ZR));
    kv_mul(kv_s(KV_ZR3), kv_s(KV_ZR2), kv_s(KV_ZR));
    j = 0;
    while j < 16 fuel 16 {
        kv_mul(kv_rt(j, 1), kv_rt(j, 0), kv_s(KV_BETA));
        j = j + 1;
    }
    // the top R digits
    kv_gather(0, 0, ax, ay);
    kv_copy(az, kv_s(KV_ONE));
    xj_asm_addi64(KJ_R12, 80);
    xj_asm_call32(kv_off_add[1]);
    // 25 positions
    kj_movi(KJ_R13, 24);
    let top = xj_pos;
    i = 0;
    while i < 5 fuel 5 {
        xj_asm_call32(kv_off_dbl);
        i = i + 1;
    }
    xj_asm_call32(kv_off_add[0]);
    xj_asm_call32(kv_off_add[1]);
    kj_test(KJ_R13, 1);
    let odd = kj_jcc_fwd(KJ_CC_NZ);
    xj_asm_call32(kv_off_add[2]);
    xj_asm_call32(kv_off_add[3]);
    kj_patch(odd);
    xj_asm_subi64(KJ_R13, 1);
    kj_jcc(KJ_CC_NS, top);
    // corrections of even halves: into NX.., merged where record word 9
    kj_lea(KJ_R14, KJ_RDI, KV_NX * KV_SL);
    i = 0;
    while i < 4 fuel 4 {
        xjk_kmovw_load(3, KJ_R12, 72);
        xj_asm_call32(kv_off_add[i]);
        j = 0;
        while j < 15 fuel 15 {
            xjk_vmovdqu64_load(j, KJ_RDI, KV_NX * KV_SL + 64 * j);
            xjk_vmovdqu64_store_k(KJ_RDI, 64 * j, j, 3);
            j = j + 1;
        }
        i = i + 1;
    }
    kv_mul(kv_s(KV_OZ), az, kv_s(KV_ZR));
    kv_copy(kv_gd(KJ_R15, KV_SL), ax);
    kv_copy(kv_gd(KJ_R15, 2 * KV_SL), ay);
    kv_copy(kv_gd(KJ_R15, 3 * KV_SL), kv_s(KV_OZ));
    kv_out64(kv_s(KV_OW), kv_s(KV_OZ));
    xjk_vzeroupper();
    kj_epilogue_tail();
    return off;
}

fn kv_sqrn(d: u64, a: u64, n: u64) -> u64 {
    kv_args(d, a, a);
    kj_movi(11, n);
    return xj_asm_call32(kv_off_sqrn);
}

// The displacement of kv's constant k (a u64 at KV_CST + 8 k).
@pre(k < 64)
fn kv_c(k: u64) -> u64 {
    return KV_CST + 8 * k;
}

// A slot at displacement d (wrapping, may be negative) from register b,
// as kv_s gives one from rdi.
fn kv_gd(b: u64, d: u64) -> u64 {
    return (b << 32) | (d & 4294967295);
}

// Slot d (52-bit limbs) = the four 64-bit words in rows 0..3 of slot w
// (slot references, kv_s / kv_gd).
fn kv_to52(d: u64, w: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        kv_ldz(j, w, j);
        j = j + 1;
    }
    xjz_mov(10, 0);
    j = 1;
    while j < 4 fuel 3 {
        xjz_vpsrlq(10 + j, j - 1, 64 - 12 * j);
        xjz_vpsllq(20, j, 12 * j);
        xjz_vporq(10 + j, 10 + j, 20);
        j = j + 1;
    }
    xjz_vpsrlq(14, 3, 16);
    j = 0;
    while j < 5 fuel 5 {
        if j < 4 {
            kv_m52(10 + j);
        }
        kv_stz(d, j, 10 + j);
        j = j + 1;
    }
    return 0;
}

// Rows 0..3 of slot w = slot a (normalized: below 2p) reduced below p, as
// four 64-bit words: t = a + 2^256 - p, kept where it reaches 2^256.
fn kv_out64(w: u64, a: u64) -> u64 {
    let j = 0;
    while j < 5 fuel 5 {
        kv_ldz(j, a, j);
        j = j + 1;
    }
    xjz_bc(0xd4, 10, 0, KJ_RDI, kv_c(KC_C));
    j = 1;
    while j < 5 fuel 4 {
        xjz_vpsrlq(20, 9 + j, 52);
        kv_m52(9 + j);
        xjz_vpaddq(10 + j, j, 20);
        j = j + 1;
    }
    xjz_vpsllq(21, 14, 15);
    xjz_vpsraq(21, 21, 63);
    xjz_vpandq_bc(14, 14, KJ_RDI, kv_c(KC_M48));
    j = 0;
    while j < 5 fuel 5 {
        xjz_mov(15 + j, 21);
        xjz_vpternlogq(15 + j, 10 + j, j, 0xca);
        j = j + 1;
    }
    return kv_words(w);
}

// Rows 0..3 of slot w = zmm15..19 (52-bit limbs, below 2^256) as 64-bit
// words.
fn kv_words(w: u64) -> u64 {
    xjz_vpsllq(20, 16, 52);
    xjz_vporq(0, 15, 20);
    let j = 1;
    while j < 4 fuel 3 {
        xjz_vpsrlq(j, 15 + j, 12 * j);
        xjz_vpsllq(20, 16 + j, 52 - 12 * j);
        xjz_vporq(j, j, 20);
        j = j + 1;
    }
    j = 0;
    while j < 4 fuel 4 {
        kv_stz(w, j, j);
        j = j + 1;
    }
    return 0;
}

// kv_out64 mod n: slot a below 2n -> below n, as 64-bit words in slot w
// (t = a - n kept where it is not negative).
fn kv_outn(w: u64, a: u64) -> u64 {
    let j = 0;
    while j < 5 fuel 5 {
        kv_ldz(j, a, j);
        xjz_bc(0xfb, 10 + j, j, KJ_RDI, kv_c(KC_N + j));
        j = j + 1;
    }
    j = 0;
    while j < 4 fuel 4 {
        xjz_vpsraq(20, 10 + j, 52);
        kv_m52(10 + j);
        xjz_vpaddq(11 + j, 11 + j, 20);
        j = j + 1;
    }
    xjz_vpsraq(21, 14, 63);
    j = 0;
    while j < 5 fuel 5 {
        xjz_mov(15 + j, 21);
        xjz_vpternlogq(15 + j, j, 10 + j, 0xca);
        j = j + 1;
    }
    return kv_words(w);
}

// nmul: [r8] = [r9] [r10] 2^-260 mod n (Montgomery, radix 2^52), below 2n
// and normalized when [r9] [r10] < 2^260 n. Accumulators t0..t5 rotate
// through zmm10..15; m = t0 n' mod 2^52 in zmm20.
fn kv_gen_nmul() -> u64 {
    let off = xj_pos;
    let i = 0;
    while i < 5 fuel 5 {
        xjk_vmovdqu64_load(i, 9, 64 * i);
        i = i + 1;
    }
    let z = 10;
    while z < 16 fuel 6 {
        kv_zero(z);
        z = z + 1;
    }
    i = 0;
    while i < 5 fuel 5 {
        let j = 0;
        while j < 5 fuel 5 {
            xjz_madd52lo_m(10 + (i + j) % 6, i, 10, 64 * j);
            xjz_madd52hi_m(10 + (i + j + 1) % 6, i, 10, 64 * j);
            j = j + 1;
        }
        let t0 = 10 + i % 6;
        kv_zero(20);
        xjz_madd52lo_bc(20, t0, KJ_RDI, kv_c(KC_NP));
        j = 0;
        while j < 5 fuel 5 {
            xjz_madd52lo_bc(10 + (i + j) % 6, 20, KJ_RDI, kv_c(KC_N + j));
            xjz_madd52hi_bc(10 + (i + j + 1) % 6, 20, KJ_RDI, kv_c(KC_N + j));
            j = j + 1;
        }
        xjz_vpsrlq(21, t0, 52);
        xjz_vpaddq(10 + (i + 1) % 6, 10 + (i + 1) % 6, 21);
        kv_zero(t0);
        i = i + 1;
    }
    let j = 0;
    while j < 5 fuel 5 {
        let t = 10 + (5 + j) % 6;
        if j < 4 {
            let u = 10 + (6 + j) % 6;
            xjz_vpsrlq(21, t, 52);
            kv_m52(t);
            xjz_vpaddq(u, u, 21);
        }
        xjk_vmovdqu64_store_k(8, 64 * j, t, 0);
        j = j + 1;
    }
    xj_asm_ret();
    return off;
}

// zmm d..d+2 += the columns 0..2 of (zmm c..c+2) (constant limbs k..k+2).
fn kv_pmul3(d: u64, c: u64, k: u64) -> u64 {
    let i = 0;
    while i < 3 fuel 3 {
        let j = 0;
        while j < 3 && i + j < 3 fuel 3 {
            xjz_madd52lo_bc(d + i + j, c + i, KJ_RDI, kv_c(k + j));
            if i + j < 2 {
                xjz_madd52hi_bc(d + i + j + 1, c + i, KJ_RDI, kv_c(k + j));
            }
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}

// zmm10..12 (a value below 2^155 in size, mod 2^156: limbs 0, 1 and a
// signed top) -> its absolute value in rows 0..2 of [r8 + disp], all ones
// in row 3's lanes where it was negative; lanes of 2^129 or more into the
// KV_BADH row.
fn kv_split_out(disp: u64) -> u64 {
    xjz_vpsraq(20, 10, 52);
    kv_m52(10);
    xjz_vpaddq(11, 11, 20);
    xjz_vpsraq(20, 11, 52);
    kv_m52(11);
    xjz_vpaddq(12, 12, 20);
    xjz_vpsllq(12, 12, 12);
    xjz_vpsraq(12, 12, 12);
    xjz_vpsraq(29, 12, 63);
    kv_zero(28);
    let j = 0;
    while j < 3 fuel 3 {
        xjz_vpsubq(13 + j, 28, 10 + j);
        j = j + 1;
    }
    xjz_vpsraq(20, 13, 52);
    kv_m52(13);
    xjz_vpaddq(14, 14, 20);
    xjz_vpsraq(20, 14, 52);
    kv_m52(14);
    xjz_vpaddq(15, 15, 20);
    j = 0;
    while j < 3 fuel 3 {
        xjz_mov(16 + j, 29);
        xjz_vpternlogq(16 + j, 13 + j, 10 + j, 0xca);
        xjk_vmovdqu64_store_k(8, disp + 64 * j, 16 + j, 0);
        j = j + 1;
    }
    xjk_vmovdqu64_store_k(8, disp + 192, 29, 0);
    xjz_vpsrlq(20, 18, 25);
    xjk_vmovdqu64_load(21, KJ_RDI, KV_BADH * KV_SL);
    xjz_vporq(21, 21, 20);
    return xjk_vmovdqu64_store_k(KJ_RDI, KV_BADH * KV_SL, 21, 0);
}

// split: the scalar k at [r9] (5 limbs, below 2^257) as r1 + r2 lambda
// (libsecp256k1's lattice, ec_split): c1, c2 = round(k g1 / 2^384),
// round(k g2 / 2^384) from the full products (2^383 added at column 7,
// every carry taken), then r1 = k - c1 a1 - c2 a2 and r2 = c1 (-b1) -
// c2 b2 mod 2^156 (both below 2^129 in size); |r1| into the slot at [r8],
// |r2| into the next (kv_split_out).
fn kv_gen_split() -> u64 {
    let off = xj_pos;
    let i = 0;
    while i < 5 fuel 5 {
        xjk_vmovdqu64_load(i, 9, 64 * i);
        i = i + 1;
    }
    let g = 0;
    while g < 2 fuel 2 {
        let z = 10;
        while z < 20 fuel 10 {
            kv_zero(z);
            z = z + 1;
        }
        xjz_bc(0xd4, 17, 17, KJ_RDI, kv_c(KC_R19));
        i = 0;
        while i < 5 fuel 5 {
            let j = 0;
            while j < 5 fuel 5 {
                xjz_madd52lo_bc(10 + i + j, i, KJ_RDI, kv_c(KC_G1 + 5 * g + j));
                xjz_madd52hi_bc(11 + i + j, i, KJ_RDI, kv_c(KC_G1 + 5 * g + j));
                j = j + 1;
            }
            i = i + 1;
        }
        let c = 0;
        while c < 9 fuel 9 {
            xjz_vpsrlq(20, 10 + c, 52);
            xjz_vpaddq(11 + c, 11 + c, 20);
            c = c + 1;
        }
        kv_m52(17);
        kv_m52(18);
        let cb = 22 + 3 * g;
        xjz_vpsrlq(cb, 17, 20);
        xjz_vpsllq(20, 18, 32);
        xjz_vporq(cb, cb, 20);
        kv_m52(cb);
        xjz_vpsrlq(cb + 1, 18, 20);
        xjz_vpsllq(20, 19, 32);
        xjz_vporq(cb + 1, cb + 1, 20);
        kv_m52(cb + 1);
        xjz_vpsrlq(cb + 2, 19, 20);
        g = g + 1;
    }
    // r1 = k - c1 a1 - c2 a2
    let z = 10;
    while z < 16 fuel 6 {
        kv_zero(z);
        z = z + 1;
    }
    kv_pmul3(10, 22, KC_A1);
    kv_pmul3(10, 25, KC_A2);
    i = 0;
    while i < 3 fuel 3 {
        xjz_vpsubq(10 + i, i, 10 + i);
        i = i + 1;
    }
    kv_split_out(0);
    // r2 = c1 (-b1) - c2 b2 (b2 = a1)
    z = 10;
    while z < 16 fuel 6 {
        kv_zero(z);
        z = z + 1;
    }
    kv_pmul3(10, 22, KC_MB1);
    kv_pmul3(13, 25, KC_A1);
    i = 0;
    while i < 3 fuel 3 {
        xjz_vpsubq(10 + i, 10 + i, 13 + i);
        i = i + 1;
    }
    kv_split_out(KV_SL);
    xj_asm_ret();
    return off;
}

// Stream s's records (0 b1, 1 b2 at w = 5, 26 digits; 2 a1, 3 a2 at
// w = 10, 13 digits) from its half h in slot KV_H + s and the lanes to
// negate in its row 3: h | 1 = sum d_i 2^(w i) with odd d_i, the base-2^w
// digits e_i of E = (h | 1) / 2 + 2^129 (below 2^130) giving
// d_i = 2 e_i + 1 - 2^w: x = e_i - 2^(w-1), entry x ^ (x >> 63), negative
// when x is; the correction record of an even h.
@pre(s < 4)
fn kv_recode(s: u64) -> u64 {
    let w = 5;
    let nd = 26;
    let kh = KC_H5;
    let km = KC_M5;
    let kx = KC_X960;
    if s >= 2 {
        w = 10;
        nd = 13;
        kh = KC_H10;
        km = KC_M10;
        kx = KC_X120;
    }
    let hs = (KV_H + s) * KV_SL;
    let i = 0;
    while i < 4 fuel 4 {
        xjk_vmovdqu64_load(i, KJ_RDI, hs + 64 * i);
        i = i + 1;
    }
    let rc = KV_REC + 80 * (78 + s);
    xjz_vpsllq(4, 0, 63);
    xjz_bc(0xef, 4, 4, KJ_RDI, kv_c(KC_SIGN));
    xjz_vptestmq(1, 4, KJ_RDI, kv_c(KC_SIGN));
    xjk_kmovw_store(KJ_RDI, rc + 72, 1);
    xjz_bc(0xef, 4, 3, KJ_RDI, kv_c(KC_SIGN));
    xjz_vptestmq(1, 4, KJ_RDI, kv_c(KC_SIGN));
    xjk_kmovw_store(KJ_RDI, rc + 64, 1);
    if s < 2 {
        xjk_vmovdqu64_load(8, KJ_RDI, KV_LANES);
    } else {
        kv_zero(8);
    }
    xjk_vmovdqu64_store_k(KJ_RDI, rc, 8, 0);
    xjz_bc(0xeb, 0, 0, KJ_RDI, kv_c(KC_ONE));
    i = 0;
    while i < 2 fuel 2 {
        xjz_vpsrlq(5 + i, i, 1);
        xjz_vpsllq(20, i + 1, 51);
        xjz_vporq(5 + i, 5 + i, 20);
        kv_m52(5 + i);
        i = i + 1;
    }
    xjz_vpsrlq(7, 2, 1);
    xjz_bc(0xd4, 7, 7, KJ_RDI, kv_c(KC_E129));
    i = 0;
    while i < nd && i < 26 fuel 26 {
        let b = w * i;
        let l = b / 52;
        let o = b % 52;
        xjz_vpsrlq(9, 5 + l, o);
        if o + w > 52 && l < 2 {
            xjz_vpsllq(20, 6 + l, 52 - o);
            xjz_vporq(9, 9, 20);
        }
        xjz_vpandq_bc(9, 9, KJ_RDI, kv_c(km));
        xjz_bc(0xfb, 9, 9, KJ_RDI, kv_c(kh));
        xjz_vpsraq(20, 9, 63);
        xjz_rrr(1, 0xef, 21, 9, 20);
        if s < 2 {
            xjz_mov(22, 8);
        } else {
            kv_zero(22);
        }
        xjz_madd52lo_bc(22, 21, KJ_RDI, kv_c(kx));
        let p = i;
        if s >= 2 && i < 13 {
            p = 2 * i;
        }
        let ro = KV_REC + 80 * ecv_rec(s, p);
        xjk_vmovdqu64_store_k(KJ_RDI, ro, 22, 0);
        xjz_rrr(1, 0xef, 23, 9, 3);
        xjz_vptestmq(1, 23, KJ_RDI, kv_c(KC_SIGN));
        xjk_kmovw_store(KJ_RDI, ro + 64, 1);
        i = i + 1;
    }
    return 0;
}

// prep: per lane, R (KV_IX, KV_IY: 64-bit words) into KV_RX, KV_RY; from
// z, s and 1/r mod n (KV_IZ, KV_IS, KV_IR) u2 = s / r and u1' = z / r
// (u1 = -u1') by three Montgomery products, w = (1/r) 2^520 2^-260 first;
// their halves (kv_gen_split; u1's negated by flipping their signs) and
// every record (kv_recode). Lanes with a half of 2^129 or more are not 0
// in the KV_BADH row (the caller sends them to the scalar code; never seen).
fn kv_gen_prep() -> u64 {
    let off = xj_pos;
    kv_to52(kv_s(KV_RX), kv_s(KV_IX));
    kv_to52(kv_s(KV_RY), kv_s(KV_IY));
    kv_to52(kv_s(KV_ZN), kv_s(KV_IZ));
    kv_to52(kv_s(KV_SN), kv_s(KV_IS));
    kv_to52(kv_s(KV_RN), kv_s(KV_IR));
    kv_zero(0);
    xjk_vmovdqu64_store_k(KJ_RDI, KV_BADH * KV_SL, 0, 0);
    kv_args(kv_s(KV_W), kv_s(KV_RN), kv_s(KV_R2S));
    xj_asm_call32(kv_off_nmul);
    kv_args(kv_s(KV_U2), kv_s(KV_SN), kv_s(KV_W));
    xj_asm_call32(kv_off_nmul);
    kv_args(kv_s(KV_U1), kv_s(KV_ZN), kv_s(KV_W));
    xj_asm_call32(kv_off_nmul);
    kj_lea(9, KJ_RDI, KV_U2 * KV_SL);
    kj_lea(8, KJ_RDI, KV_H * KV_SL);
    xj_asm_call32(kv_off_split);
    kj_lea(9, KJ_RDI, KV_U1 * KV_SL);
    kj_lea(8, KJ_RDI, (KV_H + 2) * KV_SL);
    xj_asm_call32(kv_off_split);
    let s = 2;
    while s < 4 fuel 2 {
        xjk_vmovdqu64_load(0, KJ_RDI, (KV_H + s) * KV_SL + 192);
        xjz_bc(0xef, 0, 0, KJ_RDI, kv_c(KC_SIGN));
        xjk_vmovdqu64_store_k(KJ_RDI, (KV_H + s) * KV_SL + 192, 0, 0);
        s = s + 1;
    }
    s = 0;
    while s < 4 fuel 4 {
        kv_recode(s);
        s = s + 1;
    }
    xj_asm_ret();
    return off;
}

// The square root entry f(kv): per lane, x (KV_QX, 64-bit words, below p)
// -> y = (x^3 + 7)^((p+1)/4) into KV_QY and y^2 - (x^3 + 7) into KV_QD,
// both reduced below p (x is an R when KV_QD is 0), on libsecp256k1's
// addition chain (k6_vsqrt's): 253 squarings, 13 multiplications.
fn kv_gen_sqrt() -> u64 {
    let off = xj_pos;
    let x = kv_s(KV_QT);
    let t = kv_s(KV_QT + 1);
    let a = kv_s(KV_QT + 2);
    let x2 = kv_s(KV_QT + 3);
    let x3 = kv_s(KV_QT + 4);
    let x6 = kv_s(KV_QT + 5);
    let x9 = kv_s(KV_QT + 6);
    let x11 = kv_s(KV_QT + 7);
    let x22 = kv_s(KV_QT + 8);
    let x44 = kv_s(KV_QT + 9);
    let x88 = kv_s(KV_QT + 10);
    let x176 = kv_s(KV_QT + 11);
    let x220 = kv_s(KV_QT + 12);
    let x223 = kv_s(KV_QT + 13);
    let y = kv_s(KV_QT + 14);
    let y2 = kv_s(KV_QT + 15);
    kv_to52(x, kv_s(KV_QX));
    kv_sqr(t, x);
    kv_mul(t, t, x);
    kv_lc(a, t, 1, kv_s(KV_SEVEN), 1, 0, 0, KV_KP0);
    kv_sqr(x2, a);
    kv_mul(x2, x2, a);
    kv_sqr(x3, x2);
    kv_mul(x3, x3, a);
    kv_sqrn(x6, x3, 3);
    kv_mul(x6, x6, x3);
    kv_sqrn(x9, x6, 3);
    kv_mul(x9, x9, x3);
    kv_sqrn(x11, x9, 2);
    kv_mul(x11, x11, x2);
    kv_sqrn(x22, x11, 11);
    kv_mul(x22, x22, x11);
    kv_sqrn(x44, x22, 22);
    kv_mul(x44, x44, x22);
    kv_sqrn(x88, x44, 44);
    kv_mul(x88, x88, x44);
    kv_sqrn(x176, x88, 88);
    kv_mul(x176, x176, x88);
    kv_sqrn(x220, x176, 44);
    kv_mul(x220, x220, x44);
    kv_sqrn(x223, x220, 3);
    kv_mul(x223, x223, x3);
    kv_sqrn(y, x223, 23);
    kv_mul(y, y, x22);
    kv_sqrn(y, y, 6);
    kv_mul(y, y, x2);
    kv_sqrn(y, y, 2);
    kv_sqr(y2, y);
    kv_lc(t, y2, 1, a, 256 | 1, 0, 0, KV_KP2);
    kv_out64(kv_s(KV_QY), y);
    kv_out64(kv_s(KV_QD), t);
    xjk_vzeroupper();
    xj_asm_ret();
    return off;
}

// ---- batched inversions across groups of eight (Montgomery's trick, one
// chain per lane) ----
//
// ec_recover_batch's IFMA path keeps group g (eight entries) at slots
// KV_GA + 8 (g + 1) .. + 7 (kv_grp): 0 64-bit words in and out, 1 r or X,
// 2 the prefix c or Y, 3 Z, 4 the prefix P, 5 x and 6 y as words. The
// slots of "group -1" hold the chains' starts: 2^260 mod n at slot 2 (so
// c_0 = M(2^260, r_0) = r_0) and 1 at slot 4. Each entry gets rsi: the
// number of groups (pre) or the last group's address (post).

fn kv_grp(s: u64) -> u64 {
    return kv_gd(KJ_RSI, s * KV_SL);
}

fn kv_prevg(s: u64) -> u64 {
    return kv_gd(KJ_RSI, wsub(s * KV_SL, 8 * KV_SL));
}

// rcx = rsi (the count), rsi = group 0.
fn kv_loop_up() -> u64 {
    kj_rr(KJ_OMOV, KJ_RCX, KJ_RSI);
    kj_lea(KJ_RSI, KJ_RDI, (KV_GA + 8) * KV_SL);
    return xj_pos;
}

fn kv_next_up(top: u64) -> u64 {
    xj_asm_addi64(KJ_RSI, 8 * KV_SL);
    xj_asm_subi64(KJ_RCX, 1);
    return kj_jcc(KJ_CC_NZ, top);
}

// rdx = group 0 (rsi the last group, walking down).
fn kv_loop_down() -> u64 {
    kj_lea(KJ_RDX, KJ_RDI, (KV_GA + 8) * KV_SL);
    return xj_pos;
}

fn kv_next_down(top: u64) -> u64 {
    xj_asm_subi64(KJ_RSI, 8 * KV_SL);
    kj_rr(KJ_OCMP, KJ_RSI, KJ_RDX);
    return kj_jcc(KJ_CC_NC, top);
}

// ninv pre: r (words, slot 0) to 52-bit limbs (slot 1), c_g = M(c_(g-1),
// r_g) (slot 2); the last c reduced below n into KV_NI's words.
fn kv_gen_ninv_pre() -> u64 {
    let off = xj_pos;
    let top = kv_loop_up();
    kv_to52(kv_grp(1), kv_grp(0));
    kv_args(kv_grp(2), kv_prevg(2), kv_grp(1));
    xj_asm_call32(kv_off_nmul);
    kv_next_up(top);
    kv_outn(kv_s(KV_NI), kv_prevg(2));
    xjk_vzeroupper();
    xj_asm_ret();
    return off;
}

// ninv post: u = 1/c_last (KV_NI's words, from the caller); from the last
// group down 1/r_g = M(u, c_(g-1)) into slot 0's words (below n), then
// u = M(u, r_g).
fn kv_gen_ninv_post() -> u64 {
    let off = xj_pos;
    let u = kv_s(KV_UN);
    let t = kv_s(KV_T);
    kv_to52(u, kv_s(KV_NI));
    let top = kv_loop_down();
    kv_args(t, u, kv_prevg(2));
    xj_asm_call32(kv_off_nmul);
    kv_outn(kv_grp(0), t);
    kv_args(u, u, kv_grp(1));
    xj_asm_call32(kv_off_nmul);
    kv_next_down(top);
    xjk_vzeroupper();
    xj_asm_ret();
    return off;
}

// zinv pre: P_g = P_(g-1) Z_g (slot 4); the last P below p into KV_NI.
fn kv_gen_zinv_pre() -> u64 {
    let off = xj_pos;
    let top = kv_loop_up();
    kv_mul(kv_grp(4), kv_prevg(4), kv_grp(3));
    kv_next_up(top);
    kv_out64(kv_s(KV_NI), kv_prevg(4));
    xjk_vzeroupper();
    xj_asm_ret();
    return off;
}

// zinv post: u = 1/P_last (KV_NI); from the last group down 1/Z_g =
// u P_(g-1), u = u Z_g, x = X / Z^2 and y = Y / Z^3 into slots 5 and 6
// as words below p.
fn kv_gen_zinv_post() -> u64 {
    let off = xj_pos;
    let u = kv_s(KV_UN);
    let zi = kv_s(KV_T);
    let z2 = kv_s(KV_T + 1);
    let z3 = kv_s(KV_T + 2);
    let t = kv_s(KV_T + 3);
    kv_to52(u, kv_s(KV_NI));
    let top = kv_loop_down();
    kv_mul(zi, u, kv_prevg(4));
    kv_mul(u, u, kv_grp(3));
    kv_sqr(z2, zi);
    kv_mul(z3, z2, zi);
    kv_mul(t, kv_grp(1), z2);
    kv_out64(kv_grp(5), t);
    kv_mul(t, kv_grp(2), z3);
    kv_out64(kv_grp(6), t);
    kv_next_down(top);
    xjk_vzeroupper();
    xj_asm_ret();
    return off;
}

// 1 when cpuid leaf 7 has AVX512IFMA (ebx bit 21) besides xjk_have's
// AVX-512 F, BW, VL and OS zmm state.
fn kv_have() -> u64 {
    if kv_ok != 0 {
        return kv_ok;
    }
    kv_ok = 2;
    if xjk_have() != 1 {
        return kv_ok;
    }
    let f = xjn_probe_build();
    let buf = rt_alloc(16);
    kj_cpuid(f, 7, buf);
    if ((xjn_get32(buf + 4) >> 21) & 1) == 1 {
        kv_ok = 1;
    }
    return kv_ok;
}

// The environment switch TL_IFMA=0 (tl0c/det.tl): open, read and close of
// /proc/self/environ and a scan of what was read; it picks which generated
// code runs (IFMA or not), not what ecrecover returns.
world secp256k1_jit_os {
    env: kv_env_open, kv_env_off;
}

@trusted("open(2), read-only, of the NUL-terminated path /proc/self/environ in the 24-byte global kv_envp") fn kv_env_open() -> u64 { return syscall6(2, bufaddr(kv_envp), 0, 0, 0, 0, 0); }

// 1 when the environment holds TL_IFMA=0.
fn kv_env_off() -> u64 {
    let fd = kv_env_open();
    if slt(fd, 0) == 1 {
        return 0;
    }
    let b = rt_mmap(KV_ENVCAP);
    let n = 0;
    let more = 1;
    let t = 0;
    while more == 1 && n < KV_ENVCAP && t < 256 fuel 256 {
        let r = syscall6(0, fd, b + n, KV_ENVCAP - n, 0, 0, 0);
        if slt(r, 1) == 1 || r > KV_ENVCAP - n {
            more = 0;
        } else {
            n = n + r;
        }
        t = t + 1;
    }
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if n <= KV_ENVCAP {
        return kv_env_scan(b, n);
    }
    return 0;
}

// 1 when one of the n bytes of NUL-separated environment strings at b is
// TL_IFMA=0. pos is the length of the current string so far, capped at 10;
// ok that its first min(pos, 9) bytes match kv_envk.
@span(b, n) @pre(n <= KV_ENVCAP)
fn kv_env_scan(b: u64, n: u64) -> u64 {
    let pos = 0;
    let ok = 1;
    let i = 0;
    while i < n fuel 262144 {
        let c = load8(b + i);
        if c == 0 {
            if ok == 1 && pos == 9 {
                return 1;
            }
            pos = 0;
            ok = 1;
        } else {
            if pos < 9 {
                if c != kv_envk[pos] {
                    ok = 0;
                }
            }
            if pos < 10 {
                pos = pos + 1;
            }
        }
        i = i + 1;
    }
    return ok == 1 && pos == 9;
}

// k6v slot a (four 64-bit limbs, < p) -> five 52-bit limbs at
// kv + off + stride i.
@span(kv, KV_MAP)
@pre(off <= 261880 && stride <= 64 && a < 5248)
fn kv_put52(kv: u64, off: u64, stride: u64, a: u64) -> u64 {
    let a0 = k6v[a * 4];
    let a1 = k6v[a * 4 + 1];
    let a2 = k6v[a * 4 + 2];
    let a3 = k6v[a * 4 + 3];
    let m = 4503599627370495;
    let p = kv + off;
    store64(p, a0 & m);
    store64(p + stride, ((a0 >> 52) | (a1 << 12)) & m);
    store64(p + 2 * stride, ((a1 >> 40) | (a2 << 24)) & m);
    store64(p + 3 * stride, ((a2 >> 28) | (a3 << 36)) & m);
    return store64(p + 4 * stride, a3 >> 16);
}

// Slot s of kv = the value with 52-bit limbs l0..l4 in every lane.
@span(kv, KV_MAP)
@pre(s < 800)
fn kv_fill(kv: u64, s: u64, l0: u64, l1: u64, l2: u64, l3: u64, l4: u64) -> u64 {
    let l = 0;
    while l < 8 fuel 8 {
        let p = kv + s * KV_SL + 8 * l;
        store64(p, l0);
        store64(p + 64, l1);
        store64(p + 128, l2);
        store64(p + 192, l3);
        store64(p + 256, l4);
        l = l + 1;
    }
    return 0;
}

// kv's constants k..k+4 = v0..v4.
@span(kv, KV_MAP)
@pre(k < 64)
fn kv_cst(kv: u64, k: u64, v0: u64, v1: u64, v2: u64, v3: u64, v4: u64) -> u64 {
    let p = kv + KV_CST + 8 * k;
    store64(p, v0);
    store64(p + 8, v1);
    store64(p + 16, v2);
    store64(p + 24, v3);
    return store64(p + 32, v4);
}

// The IFMA engine and kv's constants and G table (once); sets k6j_ifma
// and k6j_kv, or leaves k6j_ifma 0 when the CPU lacks IFMA, TL_IFMA=0 or
// kv_off is 1. Needs k6_gbig's table.
fn kv_build() -> u64 {
    k6j_ifma = 0;
    k6j_vsqrt = 0;
    if kv_off == 1 || kv_have() != 1 {
        return 0;
    }
    if kv_page == 0 {
        if kv_env_off() == 1 {
            kv_off = 1;
            return 0;
        }
        let kv = rt_mmap(KV_MAP);
        k6j_kv = kv;
        let m = 4503599627370495;
        store64(kv + KV_CST, m);
        store64(kv + KV_CST + 8, 281474976710655);
        store64(kv + KV_CST + 16, 4294968273);
        store64(kv + KV_CST + 24, 68719492368);
        kv_fill(kv, KV_ONE, 1, 0, 0, 0, 0);
        let l = 0;
        while l < 8 fuel 8 {
            kv_put52(kv, KV_BETA * KV_SL + 8 * l, 64, K6_BETA);
            l = l + 1;
        }
        kv_fill(kv, KV_KP0, 0, 0, 0, 0, 0);
        let p0 = 4503595332402223;
        let p4 = 281474976710655;
        kv_fill(kv, KV_KP2, 2 * p0, 2 * m, 2 * m, 2 * m, 2 * p4);
        kv_fill(kv, KV_KP6, 6 * p0, 6 * m, 6 * m, 6 * m, 6 * p4);
        kv_fill(kv, KV_KP16, 16 * p0, 16 * m, 16 * m, 16 * m, 16 * p4);
        kv_fill(kv, KV_SEVEN, 7, 0, 0, 0, 0);
        kv_fill(kv, KV_GA + 2, 2840257520987120, 2622023306330157, 341119537, 0, 0);
        kv_fill(kv, KV_GA + 4, 1, 0, 0, 0, 0);
        kv_fill(kv, KV_R2S, 3967090139282211, 2621059144502414, 3667726976899400, 3481506921989564, 113373538797211);
        kv_cst(kv, KC_N, 666908835070273, 4058248194014205, 4503599606050524, 4503599627370495, 281474976710655);
        kv_cst(kv, KC_G1, 880271899209777, 359671511121545, 709095161965194, 1896513790348873, 53355609171924);
        kv_cst(kv, KC_G1 + 5, 480136722153329, 3036710731276631, 3025739031122440, 2395315966048912, 250978541895950);
        kv_cst(kv, KC_A1, 3537011105655573, 592075313438342, 3180242, 1 << 19, 1 << 25);
        kv_cst(kv, KC_A2, 299675391676376, 4356875747288444, 18139728, 0, 0);
        kv_cst(kv, KC_MB1, 1266263913391299, 3764800433850101, 14959486, 0, 0);
        kv_cst(kv, KC_NP, 3939989684007231, 1, 9223372036854775808, 16, 512);
        kv_cst(kv, KC_M5, 31, 1023, 960, 120, 0);
        l = 0;
        while l < 8 fuel 8 {
            store64(kv + KV_LANES + 8 * l, 8 * l);
            l = l + 1;
        }
        let j = 0;
        while j < 512 fuel 512 {
            let e = K6_GTAB + 4 * j;
            kv_put52(kv, KV_GT + 120 * j, 8, e);
            kv_put52(kv, KV_GT + 120 * j + 40, 8, e + 1);
            kv_put52(kv, KV_GT + 120 * j + 80, 8, e + 2);
            j = j + 1;
        }
        xj_begin();
        kv_off_mul = kv_gen_mul(0);
        kv_off_sqr = kv_gen_mul(1);
        kv_off_dbl = kv_gen_dbl();
        kv_off_madd = kv_gen_madd();
        kv_off_add[0] = kv_gen_add(0, 0);
        kv_off_add[1] = kv_gen_add(0, 1);
        kv_off_add[2] = kv_gen_add(1, 0);
        kv_off_add[3] = kv_gen_add(1, 1);
        kv_off_sqrn = kv_gen_sqrn();
        kv_off_nmul = kv_gen_nmul();
        kv_off_split = kv_gen_split();
        kv_off_prep = kv_gen_prep();
        let o = kv_gen_main();
        let o_sqrt = kv_gen_sqrt();
        let o_ni0 = kv_gen_ninv_pre();
        let o_ni1 = kv_gen_ninv_post();
        let o_zi0 = kv_gen_zinv_pre();
        let o_zi1 = kv_gen_zinv_post();
        if xj_pos > XJ_PAGE {
            exit(20);
        }
        kv_page = xj_end();
        if jm_on() == 1 {
            jm_mark(kv_off_mul);
            jm_mark(kv_off_sqr);
            jm_mark(kv_off_dbl);
            jm_mark(kv_off_madd);
            jm_mark(kv_off_add[0]);
            jm_mark(kv_off_sqrn);
            jm_mark(kv_off_nmul);
            jm_mark(kv_off_split);
            jm_mark(kv_off_prep);
            jm_mark(o);
            jm_mark(o_sqrt);
            jm_mark(o_ni0);
            jm_mark(o_zi0);
            kj_jm_page(kv_page, bufaddr(kv_jm_names));
        }
        kv_entry = kv_page + o;
        kv_sqrt_entry = kv_page + o_sqrt;
        kv_inv_entry[0] = kv_page + o_ni0;
        kv_inv_entry[1] = kv_page + o_ni1;
        kv_inv_entry[2] = kv_page + o_zi0;
        kv_inv_entry[3] = kv_page + o_zi1;
    }
    k6j_ifma = kv_entry;
    k6j_vsqrt = kv_sqrt_entry;
    k6j_vninv0 = kv_inv_entry[0];
    k6j_vninv1 = kv_inv_entry[1];
    k6j_vzinv0 = kv_inv_entry[2];
    k6j_vzinv1 = kv_inv_entry[3];
    return 1;
}

// jit_map.tl's jm_page for the page just built (xj_len bytes of code),
// which takes a page below 2^47.
fn kj_jm_page(page: u64, names: u64) -> u64 {
    if page < 0x800000000000 && xj_len <= 0xffffffff {
        jm_page(page, xj_len, names);
    }
    return 0;
}

// The page's routines in the perf map (jit_map.tl), in jm_mark order.
var kj_jm_names: [u8; 128] = "secp_sqr secp_mul secp_dbl secp_madd secp_jadd secp_mulentry secp_sqrn secp_binv secp_rtab secp_rtab2 secp_shamir";

fn secp256k1_use_jit() -> u64 {
    sk_init();
    k6_init();
    let base = kj_find(0);
    let nbase = kj_find(1);
    if base == 0 || nbase == 0 {
        return secp256k1_use_generic();
    }
    k6v[KJ_NSL * 4] = K6N_0;
    k6v[KJ_NSL * 4 + 1] = K6N_1;
    k6v[KJ_NSL * 4 + 2] = K6N_2;
    k6v[KJ_NSL * 4 + 3] = K6N_3;
    k6v[KJ_PSL * 4] = 18446744069414583343;
    k6v[KJ_PSL * 4 + 1] = SK_ONES;
    k6v[KJ_PSL * 4 + 2] = SK_ONES;
    k6v[KJ_PSL * 4 + 3] = SK_ONES;
    if kj_page == 0 {
        kj_adx_ok = kj_have_adx();
        xj_begin();
        kj_off_sqr = xj_pos;
        if kj_adx_ok == 1 {
            kj_gen_mulx(1, 0);
        } else {
            kj_gen_mul(1, 0);
        }
        kj_off_mul = xj_pos;
        if kj_adx_ok == 1 {
            kj_gen_mulx(0, 0);
        } else {
            kj_gen_mul(0, 0);
        }
        let o_mulc = xj_pos;
        if kj_adx_ok == 1 {
            kj_gen_mulx(0, 1);
        } else {
            kj_gen_mul(0, 1);
        }
        let o_dbl = kj_gen_dbl(base);
        let o_madd = kj_gen_madd(base);
        let o_jadd = kj_gen_jadd(base);
        let o_mul = kj_gen_mulentry(base, o_mulc);
        let o_sqrn = kj_gen_sqrn(base);
        let o_binv = kj_gen_binv(base);
        let o_rtab = kj_gen_rtab(base);
        let o_rtab2 = kj_gen_rtab2(base);
        let o_shamir = kj_gen_shamir(base, o_binv);
        kj_page = xj_end();
        if jm_on() == 1 {
            jm_mark(kj_off_sqr);
            jm_mark(kj_off_mul);
            jm_mark(o_dbl);
            jm_mark(o_madd);
            jm_mark(o_jadd);
            jm_mark(o_mul);
            jm_mark(o_sqrn);
            jm_mark(o_binv);
            jm_mark(o_rtab);
            jm_mark(o_rtab2);
            jm_mark(o_shamir);
            kj_jm_page(kj_page, bufaddr(kj_jm_names));
        }
        kj_e_rtab = kj_page + o_rtab;
        kj_e_rtab2 = kj_page + o_rtab2;
        kj_e_shamir = kj_page + o_shamir;
        kj_e_binv = kj_page + o_binv;
        kj_e_dbl = kj_page + o_dbl;
        kj_e_madd = kj_page + o_madd;
        kj_e_jadd = kj_page + o_jadd;
        kj_e_mul = kj_page + o_mul;
        kj_e_sqrn = kj_page + o_sqrn;
    }
    k6j_vbase = base;
    k6j_nbase = nbase;
    k6j_dbl = kj_e_dbl;
    k6j_madd = kj_e_madd;
    k6j_jadd = kj_e_jadd;
    k6j_mul = kj_e_mul;
    k6j_sqrn = kj_e_sqrn;
    k6j_binv = kj_e_binv;
    k6j_rtab = kj_e_rtab;
    k6j_rtab2 = kj_e_rtab2;
    k6j_naf = kj_find_naf();
    k6j_shamir = 0;
    if k6j_naf != 0 {
        k6j_shamir = kj_e_shamir;
    }
    k6_gbig();
    kv_build();
    return 1;
}

@total fn secp256k1_use_generic() -> u64 {
    k6j_ifma = 0;
    k6j_vsqrt = 0;
    k6j_dbl = 0;
    k6j_madd = 0;
    k6j_jadd = 0;
    k6j_mul = 0;
    k6j_sqrn = 0;
    k6j_binv = 0;
    k6j_rtab = 0;
    k6j_rtab2 = 0;
    k6j_shamir = 0;
    return 0;
}
