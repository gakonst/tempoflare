// BN254 (alt_bn128) precompiles 0x06 ecAdd, 0x07 ecMul and 0x08 ecPairing
// on generated x86-64 code. bnj_init() writes, once, mulx / adcx / adox
// (BMI2 + ADX) routines for the whole tower and the curve formulas into one
// mmap'd page and sets bnj_on; crypto/bn254_precompile.tl's entry points
// then run bnj_add_precompile / bnj_mul_precompile / bnj_pairing_precompile
// instead of crypto/bn254.tl's tl0 engine, which stays the reference: it
// runs on CPUs without BMI2 / ADX, in the SPF core (src-tl/spf/
// bn254_nojit.tl) and whenever bnj_off is 1 (drivers/bn254.tl "diff"
// checks both on random and edge inputs, bit for bit). Public data only:
// nothing here is constant time. Link after crypto/bn254.tl (bn_khex).
//
// An Fp element is a 32-byte slot of the global block bnj_m: four 64-bit
// limbs, little endian, Montgomery form (x * 2^256 mod p), fully reduced.
// Fp2 / Fp6 / Fp12 use crypto/bn254.tl's tower and slot layout (2, 6, 12
// consecutive slots). Montgomery products scan the operands with the
// reduction interleaved (CIOS): the running sum t0..t4 in r8..r12, each row
// one mulx chain on two carry chains (adox low words, adcx high words), then
// one reduction row m = t0 n0, t += m p; p < 2^254 keeps every row below
// 2^320 and the result below 2p (one conditional subtraction), also for the
// two-product rows of the Fp2 product.
//
// What runs here:
//   ecAdd / ecMul: projective G1 with the complete formulas of
//     Renes-Costello-Batina (a = 0, algorithms 7 and 9; E(Fp) has prime
//     order), ecMul by double-and-add over the 256-bit scalar.
//   ecPairing: G2 membership by the endomorphism test of Dai-Lin-Zhao-Zhou
//     (eprint 2022/348): Q in G2 iff [u+1]Q + psi([u]Q) + psi^2([u]Q) =
//     psi^3([2u]Q), psi the untwist-Frobenius-twist (with psi^2 - t psi + p
//     = 0 the test polynomial's resultant is prime to the cofactor 2p - r,
//     so it accepts exactly the order-r points of E'(Fp2), the set
//     [r]Q = 0 accepts); the projective twist formulas are complete too
//     (#E'(Fp2) = r (2p - r) is odd). One Miller loop for all pairs (f
//     squared once per bit; crypto/bn254.tl's Jacobian steps and lines,
//     multiplied in sparse, 13 Fp2 products), then one final
//     exponentiation: the same easy part and hard-part chain as
//     crypto/bn254.tl with Granger-Scott cyclotomic squarings.

// Page layout: constants (p, 0, n0) first, read RIP-relative, then code.
const BNJ_PAGE = 262144;
const BNJ_CP = 0;
const BNJ_CZ = 32;
const BNJ_CN0 = 40;
const BNJ_P0 = 4332616871279656263;
const BNJ_P1 = 10917124144477883021;
const BNJ_P2 = 13281191951274694749;
const BNJ_P3 = 3486998266802970665;
const BNJ_N0 = 9786893198990664585;
// 2^512 mod p (to Montgomery form)
const BNJ_R20 = 17522657719365597833;
const BNJ_R21 = 13107472804851548667;
const BNJ_R22 = 5164255478447964150;
const BNJ_R23 = 493319470278259999;
const BNJ_U = 4965661367192848881;
const BNJ_LOOP_LO = 11347224129447541672;   // 6u+2 below its top bit (bit 64)
// Registers; BNJ_RIP as a base means [rip + disp32] to a page offset.
const BNJ_RAX = 0;
const BNJ_RCX = 1;
const BNJ_RDX = 2;
const BNJ_RBX = 3;
const BNJ_RSP = 4;
const BNJ_RBP = 5;
const BNJ_RSI = 6;
const BNJ_RDI = 7;
const BNJ_R13 = 13;
const BNJ_R14 = 14;
const BNJ_R15 = 15;
const BNJ_RIP = 16;
// ALU opcodes, r/m <- r direction (+2: r <- r/m).
const BNJ_ADD = 0x01;
const BNJ_ADC = 0x11;
const BNJ_SUB = 0x29;
const BNJ_SBB = 0x19;
const BNJ_XOR = 0x31;
const BNJ_AND = 0x21;
// A routine's frame: its argument addresses rdi rsi rbx rcx at rsp + 0, 8,
// 16, 24, temps from BNJ_ST. Operands of the call helpers (bnj_addr):
// BNJ_PK k + off is the address saved at rsp + 8 k plus off bytes, BNJ_TK +
// off the frame temp at rsp + off, BNJ_AK + off the address of bnj_m plus
// off. Element sizes in bytes: BNJ_E1 (Fp), BNJ_E2, BNJ_E6.
const BNJ_SD = 0;
const BNJ_SA = 8;
const BNJ_SB = 16;
const BNJ_ST = 64;
const BNJ_PK = 16777216;
const BNJ_TK = 251658240;
const BNJ_AK = 234881024;
const BNJ_E1 = 32;
const BNJ_E2 = 64;
const BNJ_E6 = 192;

// Slots of bnj_m: constants (bnj_init), then tl-side temps and the
// pairing state.
const BJS_ZERO = 0;
const BJS_ONE = 1;
const BJS_R2 = 2;
const BJS_RAW1 = 3;
const BJS_B3 = 4;      // 3 b = 9 (G1)
const BJS_B1 = 5;      // b = 3 (G1)
const BJS_B3T = 6;     // 3 b' (twist), Fp2
const BJS_G1 = 8;      // psi: x coefficient (crypto/bn254.tl's K_G1), Fp2
const BJS_G2 = 10;     // psi: y coefficient (K_G2), Fp2
const BJS_GAM = 12;    // 5 Fp2: w^(i(p-1)), i = 1..5 (Frobenius)
const BJS_B2 = 22;     // b' = 3 / (9 + i), Fp2
const BJS_ZERO2 = 24;
const BJS_ONE2 = 26;
const BJS_T = 32;      // tl-side temps 32..63
const BJS_PA = 64;     // points and membership temps 64..105
const BJS_F = 128;     // Miller value (12)
const BJS_ACC = 140;   // product of the batches' Miller values (12)
const BJS_INV = 152;   // Fp12 inverse temps 152..187
const BJS_FE = 200;    // final exponentiation 200..415
const BJS_ST = 416;    // Miller states, BNJ_SS slots each
const BNJ_SS = 22;     // T (X, Y, Z: Fp2) 0..5, xP 6, yP 7, Q 8..11, Q1 12..15, line 16..21
const BNJ_NB = 16;     // pairs per Miller batch
const BJS_N = 768;

var bnj_on: u64;
var bnj_tried: u64;
// 1: crypto/bn254_precompile.tl stays on crypto/bn254.tl (tests, no-JIT mode)
var bnj_off: u64;
var bnj_code: u64;
@capacity(BNJ_PAGE, fatal) var bnj_pos: u64;
// The slots: BJS_N and 12 more (780 of 32 bytes), so a copy of up to 12
// slots from any slot below BJS_N stays inside; and the current input's
// padded copy.
var bnj_m: [u8; 24960];
var bnj_bb: [u8; 192];
var bnj_cpu: [u8; 16];
var bnj_t: [u64; 8];
var bnj_s: [u64; 8];
var bnj_ob: u64;
var bnj_od: u64;
// Internal routines (page offsets).
var bnj_r_mul: u64;
var bnj_r_add: u64;
var bnj_r_sub: u64;
var bnj_r_f2add: u64;
var bnj_r_f2sub: u64;
var bnj_r_f2mul: u64;
var bnj_r_f2sqr: u64;
var bnj_r_f2xi: u64;
var bnj_r_f2mfp: u64;
var bnj_r_f2conj: u64;
var bnj_r_f6add: u64;
var bnj_r_f6sub: u64;
var bnj_r_f6v: u64;
var bnj_r_f6mul: u64;
var bnj_r_f6m01: u64;
var bnj_r_f6m0: u64;
var bnj_r_f12mul: u64;
var bnj_r_f12sqr: u64;
var bnj_r_cpair0: u64;
var bnj_r_cpair1: u64;
var bnj_r_add2z: u64;
var bnj_r_sub2z: u64;
var bnj_r_cycsqr: u64;
var bnj_r_mulline: u64;
var bnj_r_frob: u64;
var bnj_r_conj12: u64;
var bnj_r_psi: u64;
var bnj_r_g1add: u64;
var bnj_r_g1dbl: u64;
var bnj_r_g2add: u64;
var bnj_r_g2dbl: u64;
var bnj_r_mldbl: u64;
var bnj_r_mladd: u64;
// Entry points (code addresses) for call2.
var bnj_f_mul: u64;
var bnj_f_add: u64;
var bnj_f_sub: u64;
var bnj_f_f2add: u64;
var bnj_f_f2sub: u64;
var bnj_f_f2mul: u64;
var bnj_f_f2sqr: u64;
var bnj_f_f2xi: u64;
var bnj_f_f6add: u64;
var bnj_f_f6sub: u64;
var bnj_f_f6v: u64;
var bnj_f_f6mul: u64;
var bnj_f_f12mul: u64;
var bnj_f_f12sqr: u64;
var bnj_f_cycsqr: u64;
var bnj_f_frob: u64;
var bnj_f_conj12: u64;
var bnj_f_psi: u64;
var bnj_f_g1add: u64;
var bnj_f_g1dbl: u64;
var bnj_f_g2add: u64;
var bnj_f_g2dbl: u64;
var bnj_f_mldbl: u64;
var bnj_f_mladd: u64;

// ---- encoder ----

fn bnj_b(x: u64) -> u64 {
    if bnj_code == 0 || bnj_pos >= BNJ_PAGE {
        exit(92);
        return 0;
    }
    store8(bnj_code + bnj_pos, x & 255);
    bnj_pos = bnj_pos + 1;
    return 0;
}

fn bnj_d32(x: u64) -> u64 {
    bnj_b(x);
    bnj_b(x >> 8);
    bnj_b(x >> 16);
    return bnj_b(x >> 24);
}

fn bnj_q64(x: u64) -> u64 {
    bnj_d32(x);
    return bnj_d32(x >> 32);
}

// REX.W with R = reg bit 3 and B = rm bit 3.
fn bnj_rexw(reg: u64, rm: u64) -> u64 {
    return bnj_b(0x48 | (((reg >> 3) & 1) << 2) | ((rm >> 3) & 1));
}

fn bnj_modrr(reg: u64, rm: u64) -> u64 {
    return bnj_b(0xc0 | ((reg & 7) << 3) | (rm & 7));
}

// ModRM for [base + disp32] (SIB for rsp / r12), or [rip + disp32] to the
// page offset disp when base is BNJ_RIP (nothing may follow the disp32).
fn bnj_ea(reg: u64, base: u64, disp: u64) -> u64 {
    if base == BNJ_RIP {
        bnj_b(0x05 | ((reg & 7) << 3));
        return bnj_d32(wsub(disp, bnj_pos + 4));
    }
    bnj_b(0x80 | ((reg & 7) << 3) | (base & 7));
    if (base & 7) == 4 {
        bnj_b(0x24);
    }
    return bnj_d32(disp);
}

// mov r, [base + disp]
fn bnj_ld(r: u64, base: u64, disp: u64) -> u64 {
    bnj_rexw(r, base);
    bnj_b(0x8b);
    return bnj_ea(r, base, disp);
}

// mov [base + disp], r
fn bnj_st(base: u64, disp: u64, r: u64) -> u64 {
    bnj_rexw(r, base);
    bnj_b(0x89);
    return bnj_ea(r, base, disp);
}

// dst op= src (op BNJ_ADD ..., or 0x89 mov)
fn bnj_alu(op: u64, dst: u64, src: u64) -> u64 {
    bnj_rexw(src, dst);
    bnj_b(op);
    return bnj_modrr(src, dst);
}

fn bnj_mov(dst: u64, src: u64) -> u64 {
    return bnj_alu(0x89, dst, src);
}

// dst op= [base + disp]
fn bnj_alum(op: u64, dst: u64, base: u64, disp: u64) -> u64 {
    bnj_rexw(dst, base);
    bnj_b(op + 2);
    return bnj_ea(dst, base, disp);
}

// mulx hi, lo, [base + disp]: hi:lo = rdx [base + disp], flags kept.
fn bnj_mulx(hi: u64, lo: u64, base: u64, disp: u64) -> u64 {
    bnj_b(0xc4);
    bnj_b(((((hi >> 3) & 1) ^ 1) << 7) | 0x40 | ((((base >> 3) & 1) ^ 1) << 5) | 0x02);
    bnj_b(0x80 | (((lo & 15) ^ 15) << 3) | 0x03);
    bnj_b(0xf6);
    return bnj_ea(hi, base, disp);
}

// adcx (pfx 0x66) / adox (pfx 0xf3) dst, src
fn bnj_adx(pfx: u64, dst: u64, src: u64) -> u64 {
    bnj_b(pfx);
    bnj_rexw(dst, src);
    bnj_b(0x0f);
    bnj_b(0x38);
    bnj_b(0xf6);
    return bnj_modrr(dst, src);
}

// adcx / adox dst, [base + disp]
fn bnj_adxm(pfx: u64, dst: u64, base: u64, disp: u64) -> u64 {
    bnj_b(pfx);
    bnj_rexw(dst, base);
    bnj_b(0x0f);
    bnj_b(0x38);
    bnj_b(0xf6);
    return bnj_ea(dst, base, disp);
}

// cmovcc dst, src (cc 3: no carry)
fn bnj_cmov(cc: u64, dst: u64, src: u64) -> u64 {
    bnj_rexw(dst, src);
    bnj_b(0x0f);
    bnj_b(0x40 | cc);
    return bnj_modrr(dst, src);
}

// imul dst, [base + disp]
fn bnj_imulm(dst: u64, base: u64, disp: u64) -> u64 {
    bnj_rexw(dst, base);
    bnj_b(0x0f);
    bnj_b(0xaf);
    return bnj_ea(dst, base, disp);
}

// imul dst, src, imm32
fn bnj_imuli(dst: u64, src: u64, imm: u64) -> u64 {
    bnj_rexw(dst, src);
    bnj_b(0x69);
    bnj_modrr(dst, src);
    return bnj_d32(imm);
}

// shr r, n
fn bnj_shri(r: u64, n: u64) -> u64 {
    bnj_rexw(0, r);
    bnj_b(0xc1);
    bnj_modrr(5, r);
    return bnj_b(n);
}

// op r, imm32 (sign-extended; ext 0 add, 4 and, 5 sub)
fn bnj_immop(ext: u64, r: u64, imm: u64) -> u64 {
    bnj_rexw(0, r);
    bnj_b(0x81);
    bnj_modrr(ext, r);
    return bnj_d32(imm);
}

// mov r, imm64
fn bnj_movi(r: u64, imm: u64) -> u64 {
    bnj_rexw(0, r);
    bnj_b(0xb8 | (r & 7));
    return bnj_q64(imm);
}

// lea r, [base + disp]
fn bnj_lea(r: u64, base: u64, disp: u64) -> u64 {
    bnj_rexw(r, base);
    bnj_b(0x8d);
    return bnj_ea(r, base, disp);
}

// call rel32 to the page offset f
fn bnj_call(f: u64) -> u64 {
    bnj_b(0xe8);
    return bnj_d32(wsub(f, bnj_pos + 4));
}

// push / pop r
fn bnj_push(r: u64) -> u64 {
    if r >= 8 {
        bnj_b(0x41);
    }
    return bnj_b(0x50 | (r & 7));
}

fn bnj_pop(r: u64) -> u64 {
    if r >= 8 {
        bnj_b(0x41);
    }
    return bnj_b(0x58 | (r & 7));
}

// ---- Fp kernel pieces ----

// t0..t4 = r8..r12 (names only).
@total fn bnj_tname() -> u64 {
    let i = 0;
    while i < 5 fuel 5 {
        bnj_t[i] = 8 + i;
        i = i + 1;
    }
    return 0;
}

fn bnj_tzero() -> u64 {
    bnj_tname();
    let i = 0;
    while i < 5 fuel 5 {
        bnj_alu(BNJ_XOR, bnj_t[i], bnj_t[i]);
        i = i + 1;
    }
    return 0;
}

// t0..t4 += rdx [base + disp .. + 24]: mulx into rdi (hi) : rax (lo), lows
// on the adox chain, highs on adcx (xor clears both flags). The callers
// keep the sum below 2^320, so neither chain carries out of t4.
fn bnj_chain(base: u64, disp: u64) -> u64 {
    bnj_alu(BNJ_XOR, BNJ_RAX, BNJ_RAX);
    let j = 0;
    while j < 4 fuel 4 {
        bnj_mulx(BNJ_RDI, BNJ_RAX, base, disp + 8 * j);
        bnj_adx(0xf3, bnj_t[j], BNJ_RAX);
        bnj_adx(0x66, bnj_t[j + 1], BNJ_RDI);
        j = j + 1;
    }
    return bnj_adxm(0xf3, bnj_t[4], BNJ_RIP, BNJ_CZ);
}

// One reduction row: m = t0 n0, t += m p (t0 becomes 0), then the renaming
// t0..t4 <- t1..t4, t0.
fn bnj_redrow() -> u64 {
    bnj_mov(BNJ_RDX, bnj_t[0]);
    bnj_imulm(BNJ_RDX, BNJ_RIP, BNJ_CN0);
    bnj_chain(BNJ_RIP, BNJ_CP);
    let z = bnj_t[0];
    let i = 0;
    while i < 4 fuel 4 {
        bnj_t[i] = bnj_t[i + 1];
        i = i + 1;
    }
    bnj_t[4] = z;
    return 0;
}

// t0..t3 = t0..t3 - p when that does not borrow, through rax rdi r13 r14
// (rsi rbx rcx rbp stay).
fn bnj_condsub() -> u64 {
    bnj_s[0] = BNJ_RAX;
    bnj_s[1] = BNJ_RDI;
    bnj_s[2] = BNJ_R13;
    bnj_s[3] = BNJ_R14;
    let i = 0;
    while i < 4 fuel 4 {
        bnj_mov(bnj_s[i], bnj_t[i]);
        i = i + 1;
    }
    bnj_alum(BNJ_SUB, bnj_s[0], BNJ_RIP, BNJ_CP);
    i = 1;
    while i < 4 fuel 4 {
        bnj_alum(BNJ_SBB, bnj_s[i], BNJ_RIP, BNJ_CP + 8 * i);
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        bnj_cmov(3, bnj_t[i], bnj_s[i]);
        i = i + 1;
    }
    return 0;
}

// t = (a b [+ c e]) / 2^256 mod p, fully reduced, for a, c < 2p and b, e <
// p (one product: below 1.5 p before the subtraction; two: below 2 p).
// Operands are [reg + disp] with reg among rsi rbx rcx rbp rsp (kept).
@pre(bd < 16777216 && ed < 16777216)
fn bnj_mont(np: u64, ar: u64, ad: u64, br: u64, bd: u64, cr: u64, cd: u64, er: u64, ed: u64) -> u64 {
    bnj_tzero();
    let i = 0;
    while i < 4 fuel 4 {
        bnj_ld(BNJ_RDX, br, bd + 8 * i);
        bnj_chain(ar, ad);
        if np == 2 {
            bnj_ld(BNJ_RDX, er, ed + 8 * i);
            bnj_chain(cr, cd);
        }
        bnj_redrow();
        i = i + 1;
    }
    return bnj_condsub();
}

// Store t0..t3 at off bytes past the address saved at [rsp + sp] (mode 0,
// through rdx) or at the frame temp rsp + sp + off (mode 1).
fn bnj_tstore(mode: u64, sp: u64, off: u64) -> u64 {
    let base = BNJ_RSP;
    let o = sp + off;
    if mode == 0 {
        bnj_ld(BNJ_RDX, BNJ_RSP, sp);
        base = BNJ_RDX;
        o = off;
    }
    let i = 0;
    while i < 4 fuel 4 {
        bnj_st(base, o + 8 * i, bnj_t[i]);
        i = i + 1;
    }
    return 0;
}

// t0..t3 (r8..r11) = the 4 limbs at [base + disp].
fn bnj_tload(base: u64, disp: u64) -> u64 {
    bnj_tname();
    let i = 0;
    while i < 4 fuel 4 {
        bnj_ld(bnj_t[i], base, disp + 8 * i);
        i = i + 1;
    }
    return 0;
}

// t op= [base + disp] (op BNJ_ADD: add / adc chain, BNJ_SUB: sub / sbb).
fn bnj_tchain(op: u64, base: u64, disp: u64) -> u64 {
    bnj_alum(op, bnj_t[0], base, disp);
    let op2 = BNJ_ADC;
    if op == BNJ_SUB {
        op2 = BNJ_SBB;
    }
    let i = 1;
    while i < 4 fuel 4 {
        bnj_alum(op2, bnj_t[i], base, disp + 8 * i);
        i = i + 1;
    }
    return 0;
}

// t = t - [base + disp] mod p (both reduced): subtract, then add p masked
// by the borrow (rax = 0 - borrow) through rdi r13 r14 r15.
fn bnj_tsubmod(base: u64, disp: u64) -> u64 {
    bnj_tchain(BNJ_SUB, base, disp);
    bnj_alu(BNJ_SBB, BNJ_RAX, BNJ_RAX);
    bnj_s[0] = BNJ_RDI;
    bnj_s[1] = BNJ_R13;
    bnj_s[2] = BNJ_R14;
    bnj_s[3] = BNJ_R15;
    let i = 0;
    while i < 4 fuel 4 {
        bnj_ld(bnj_s[i], BNJ_RIP, BNJ_CP + 8 * i);
        bnj_alu(BNJ_AND, bnj_s[i], BNJ_RAX);
        i = i + 1;
    }
    bnj_alu(BNJ_ADD, bnj_t[0], bnj_s[0]);
    i = 1;
    while i < 4 fuel 4 {
        bnj_alu(BNJ_ADC, bnj_t[i], bnj_s[i]);
        i = i + 1;
    }
    return 0;
}

// t = t + [base + disp] mod p (both reduced; the sum < 2p < 2^255).
fn bnj_taddmod(base: u64, disp: u64) -> u64 {
    bnj_tchain(BNJ_ADD, base, disp);
    return bnj_condsub();
}

// t = 2 t mod p.
fn bnj_tdbl() -> u64 {
    bnj_alu(BNJ_ADD, bnj_t[0], bnj_t[0]);
    let i = 1;
    while i < 4 fuel 4 {
        bnj_alu(BNJ_ADC, bnj_t[i], bnj_t[i]);
        i = i + 1;
    }
    return bnj_condsub();
}

// ---- operands and calls inside the page ----

// reg = the address operand op names.
fn bnj_addr(reg: u64, op: u64) -> u64 {
    let k = op >> 24;
    let off = op & 16777215;
    if k == 15 {
        return bnj_lea(reg, BNJ_RSP, off);
    }
    if k == 14 {
        return bnj_movi(reg, wadd(bufaddr(bnj_m), off));
    }
    bnj_ld(reg, BNJ_RSP, 8 * k);
    if off != 0 {
        bnj_immop(0, reg, off);
    }
    return 0;
}

// Call routine f with rdi rsi rbx (rcx) = the operands d a b (c).
fn bnj_c3(f: u64, d: u64, a: u64, b: u64) -> u64 {
    bnj_addr(BNJ_RDI, d);
    bnj_addr(BNJ_RSI, a);
    bnj_addr(BNJ_RBX, b);
    return bnj_call(f);
}

fn bnj_c4(f: u64, d: u64, a: u64, b: u64, c: u64) -> u64 {
    bnj_addr(BNJ_RDI, d);
    bnj_addr(BNJ_RSI, a);
    bnj_addr(BNJ_RBX, b);
    bnj_addr(BNJ_RCX, c);
    return bnj_call(f);
}

// Copy n words from operand a to operand d.
fn bnj_copy(d: u64, a: u64, n: u64) -> u64 {
    bnj_addr(BNJ_RDI, d);
    bnj_addr(BNJ_RSI, a);
    let i = 0;
    while i < n fuel 48 {
        bnj_ld(BNJ_RAX, BNJ_RSI, 8 * i);
        bnj_st(BNJ_RDI, 8 * i, BNJ_RAX);
        i = i + 1;
    }
    return 0;
}

// Operands: argument k's element i of size sz, and frame temp i.
fn bnj_pa(k: u64, sz: u64, i: u64) -> u64 {
    return BNJ_PK * k + sz * i;
}

fn bnj_tt(sz: u64, i: u64) -> u64 {
    return BNJ_TK + BNJ_ST + sz * i;
}

// bnj_ob / bnj_od = the base register and displacement of operand op.
fn bnj_obase(op: u64, reg: u64) -> u64 {
    let k = op >> 24;
    let off = op & 16777215;
    if k == 15 {
        bnj_ob = BNJ_RSP;
        bnj_od = off;
        return 0;
    }
    if k == 14 {
        bnj_movi(reg, wadd(bufaddr(bnj_m), off));
        bnj_ob = reg;
        bnj_od = 0;
        return 0;
    }
    bnj_ld(reg, BNJ_RSP, 8 * k);
    bnj_ob = reg;
    bnj_od = off;
    return 0;
}

// Store t0..t3 to operand op (a frame temp or a saved address).
fn bnj_ostore(op: u64) -> u64 {
    let k = op >> 24;
    let off = op & 16777215;
    if k == 15 {
        return bnj_tstore(1, off, 0);
    }
    return bnj_tstore(0, 8 * k, off);
}

// ---- routines ----
// A routine is called inside the page: rdi = the destination address, rsi
// rbx rcx the sources; it clobbers every register but rsp and keeps a frame
// of its own. Returns its page offset. Outputs may alias inputs: composites
// build their result in temps and copy it last.

fn bnj_rbegin(frame: u64) -> u64 {
    let f = bnj_pos;
    bnj_immop(5, BNJ_RSP, frame);
    bnj_st(BNJ_RSP, 0, BNJ_RDI);
    bnj_st(BNJ_RSP, 8, BNJ_RSI);
    bnj_st(BNJ_RSP, 16, BNJ_RBX);
    bnj_st(BNJ_RSP, 24, BNJ_RCX);
    return f;
}

fn bnj_rend(frame: u64) -> u64 {
    bnj_immop(0, BNJ_RSP, frame);
    return bnj_b(0xc3);
}

// Copy the frame temp rsp + sp to off bytes past the destination address.
fn bnj_tcopyout(sp: u64, off: u64) -> u64 {
    bnj_ld(BNJ_RDX, BNJ_RSP, BNJ_SD);
    let i = 0;
    while i < 4 fuel 4 {
        bnj_ld(BNJ_RAX, BNJ_RSP, sp + 8 * i);
        bnj_st(BNJ_RDX, off + 8 * i, BNJ_RAX);
        i = i + 1;
    }
    return 0;
}

fn bnj_gen_rmul() -> u64 {
    let f = bnj_rbegin(64);
    bnj_mont(1, BNJ_RSI, 0, BNJ_RBX, 0, 0, 0, 0, 0);
    bnj_tstore(0, BNJ_SD, 0);
    bnj_rend(64);
    return f;
}

// add (kind 0) or sub (1) mod p on n coefficients (Fp: 1, Fp2: 2).
fn bnj_gen_raddsub(kind: u64, n: u64) -> u64 {
    let f = bnj_rbegin(64);
    let c = 0;
    while c < n fuel 2 {
        bnj_ld(BNJ_RSI, BNJ_RSP, BNJ_SA);
        bnj_ld(BNJ_RBX, BNJ_RSP, BNJ_SB);
        bnj_tload(BNJ_RSI, BNJ_E1 * c);
        if kind == 0 {
            bnj_taddmod(BNJ_RBX, BNJ_E1 * c);
        } else {
            bnj_tsubmod(BNJ_RBX, BNJ_E1 * c);
        }
        bnj_tstore(0, BNJ_SD, BNJ_E1 * c);
        c = c + 1;
    }
    bnj_rend(64);
    return f;
}

// Fp2 mul: T = -b1, d1 = a0 b1 + a1 b0, d0 = a0 b0 + a1 T (one two-product
// row each).
fn bnj_gen_rf2mul() -> u64 {
    let f = bnj_rbegin(192);
    bnj_tzero();
    bnj_tsubmod(BNJ_RBX, BNJ_E1);
    bnj_tstore(1, BNJ_ST, 0);
    bnj_mont(2, BNJ_RSI, 0, BNJ_RBX, BNJ_E1, BNJ_RSI, BNJ_E1, BNJ_RBX, 0);
    bnj_tstore(1, BNJ_ST, BNJ_E1);
    bnj_mont(2, BNJ_RSI, 0, BNJ_RBX, 0, BNJ_RSI, BNJ_E1, BNJ_RSP, BNJ_ST);
    bnj_tstore(0, BNJ_SD, 0);
    bnj_tcopyout(BNJ_ST + BNJ_E1, BNJ_E1);
    bnj_rend(192);
    return f;
}

// Fp2 sqr: s = a0 + a1 (unreduced, < 2p), m = a0 - a1, d0 = s m,
// d1 = 2 a0 a1.
fn bnj_gen_rf2sqr() -> u64 {
    let f = bnj_rbegin(256);
    bnj_tload(BNJ_RSI, 0);
    bnj_tchain(BNJ_ADD, BNJ_RSI, BNJ_E1);
    bnj_tstore(1, BNJ_ST, 0);
    bnj_tload(BNJ_RSI, 0);
    bnj_tsubmod(BNJ_RSI, BNJ_E1);
    bnj_tstore(1, BNJ_ST, 32);
    bnj_mont(1, BNJ_RSI, 0, BNJ_RSI, BNJ_E1, 0, 0, 0, 0);
    bnj_tdbl();
    bnj_tstore(1, BNJ_ST, 64);
    bnj_mont(1, BNJ_RSP, BNJ_ST, BNJ_RSP, BNJ_ST + 32, 0, 0, 0, 0);
    bnj_tstore(0, BNJ_SD, 0);
    bnj_tcopyout(BNJ_ST + 64, BNJ_E1);
    bnj_rend(256);
    return f;
}

// Fp2 d = a (9 + i) = (9 a0 - a1, a0 + 9 a1).
fn bnj_gen_rf2xi() -> u64 {
    let f = bnj_rbegin(128);
    bnj_tload(BNJ_RSI, 0);
    bnj_tdbl();
    bnj_tdbl();
    bnj_tdbl();
    bnj_taddmod(BNJ_RSI, 0);
    bnj_tsubmod(BNJ_RSI, BNJ_E1);
    bnj_tstore(1, BNJ_ST, 0);
    bnj_tload(BNJ_RSI, BNJ_E1);
    bnj_tdbl();
    bnj_tdbl();
    bnj_tdbl();
    bnj_taddmod(BNJ_RSI, BNJ_E1);
    bnj_taddmod(BNJ_RSI, 0);
    bnj_tstore(0, BNJ_SD, BNJ_E1);
    bnj_tcopyout(BNJ_ST, 0);
    bnj_rend(128);
    return f;
}

// Fp2 d = a s, s an Fp element at rbx.
fn bnj_gen_rf2mfp() -> u64 {
    let f = bnj_rbegin(64);
    bnj_mont(1, BNJ_RSI, 0, BNJ_RBX, 0, 0, 0, 0, 0);
    bnj_tstore(0, BNJ_SD, 0);
    bnj_mont(1, BNJ_RSI, BNJ_E1, BNJ_RBX, 0, 0, 0, 0, 0);
    bnj_tstore(0, BNJ_SD, BNJ_E1);
    bnj_rend(64);
    return f;
}

// Fp2 d = conj(a) = (a0, -a1).
fn bnj_gen_rf2conj() -> u64 {
    let f = bnj_rbegin(64);
    bnj_tzero();
    bnj_tsubmod(BNJ_RSI, BNJ_E1);
    bnj_tstore(0, BNJ_SD, BNJ_E1);
    bnj_tload(BNJ_RSI, 0);
    bnj_tstore(0, BNJ_SD, 0);
    bnj_rend(64);
    return f;
}

// Fp6 add / sub (r2: the Fp2 routine) coefficientwise.
fn bnj_gen_rf6lin(r2: u64) -> u64 {
    let f = bnj_rbegin(64);
    let i = 0;
    while i < 3 fuel 3 {
        bnj_c3(r2, bnj_pa(0, BNJ_E2, i), bnj_pa(1, BNJ_E2, i), bnj_pa(2, BNJ_E2, i));
        i = i + 1;
    }
    bnj_rend(64);
    return f;
}

// Fp6 d = a v = (xi a2, a0, a1).
fn bnj_gen_rf6v() -> u64 {
    let f = bnj_rbegin(128);
    bnj_c3(bnj_r_f2xi, bnj_tt(BNJ_E2, 0), bnj_pa(1, BNJ_E2, 2), 0);
    bnj_copy(bnj_pa(0, BNJ_E2, 2), bnj_pa(1, BNJ_E2, 1), 8);
    bnj_copy(bnj_pa(0, BNJ_E2, 1), bnj_pa(1, BNJ_E2, 0), 8);
    bnj_copy(bnj_pa(0, BNJ_E2, 0), bnj_tt(BNJ_E2, 0), 8);
    bnj_rend(128);
    return f;
}

// Fp6 mul (Karatsuba, 6 Fp2 products, as crypto/bn254.tl's bn6_mul):
// t_i = a_i b_i, c0 = xi ((a1 + a2)(b1 + b2) - t1 - t2) + t0,
// c1 = (a0 + a1)(b0 + b1) - t0 - t1 + xi t2,
// c2 = (a0 + a2)(b0 + b2) - t0 - t2 + t1.
// kind 1: b = (b0, b1, 0) with b0, b1 at rbx, rcx (5 products); kind 2:
// b = (b0, 0, 0) with b0 at rbx (3 products).
fn bnj_gen_rf6mul(kind: u64) -> u64 {
    let f = bnj_rbegin(640);
    let m = bnj_r_f2mul;
    let ad = bnj_r_f2add;
    let sb = bnj_r_f2sub;
    let xi = bnj_r_f2xi;
    let a0 = bnj_pa(1, BNJ_E2, 0);
    let a1 = bnj_pa(1, BNJ_E2, 1);
    let a2 = bnj_pa(1, BNJ_E2, 2);
    let b0 = bnj_pa(2, BNJ_E2, 0);
    let b1 = bnj_pa(2, BNJ_E2, 1);
    let b2 = bnj_pa(2, BNJ_E2, 2);
    if kind == 1 {
        b1 = bnj_pa(3, BNJ_E2, 0);
    }
    let t0 = bnj_tt(BNJ_E2, 0);
    let t1 = bnj_tt(BNJ_E2, 1);
    let t2 = bnj_tt(BNJ_E2, 2);
    let u = bnj_tt(BNJ_E2, 3);
    let v = bnj_tt(BNJ_E2, 4);
    let c0 = bnj_tt(BNJ_E2, 5);
    let c1 = bnj_tt(BNJ_E2, 6);
    let c2 = bnj_tt(BNJ_E2, 7);
    if kind == 2 {
        bnj_c3(m, c0, a0, b0);
        bnj_c3(m, c1, a1, b0);
        bnj_c3(m, c2, a2, b0);
    } else {
        bnj_c3(m, t0, a0, b0);
        bnj_c3(m, t1, a1, b1);
        if kind == 0 {
            bnj_c3(m, t2, a2, b2);
        }
        bnj_c3(ad, u, a1, a2);
        if kind == 0 {
            bnj_c3(ad, v, b1, b2);
            bnj_c3(m, u, u, v);
        } else {
            bnj_c3(m, u, u, b1);
        }
        bnj_c3(sb, u, u, t1);
        if kind == 0 {
            bnj_c3(sb, u, u, t2);
        }
        bnj_c3(xi, u, u, 0);
        bnj_c3(ad, c0, u, t0);
        bnj_c3(ad, u, a0, a1);
        bnj_c3(ad, v, b0, b1);
        bnj_c3(m, u, u, v);
        bnj_c3(sb, u, u, t0);
        if kind == 0 {
            bnj_c3(sb, u, u, t1);
            bnj_c3(xi, v, t2, 0);
            bnj_c3(ad, c1, u, v);
        } else {
            bnj_c3(sb, c1, u, t1);
        }
        bnj_c3(ad, u, a0, a2);
        if kind == 0 {
            bnj_c3(ad, v, b0, b2);
            bnj_c3(m, u, u, v);
            bnj_c3(sb, u, u, t0);
            bnj_c3(sb, u, u, t2);
        } else {
            bnj_c3(m, u, u, b0);
            bnj_c3(sb, u, u, t0);
        }
        bnj_c3(ad, c2, u, t1);
    }
    bnj_copy(bnj_pa(0, BNJ_E2, 0), c0, 24);
    bnj_rend(640);
    return f;
}

// Fp12 mul (Karatsuba over Fp6): t0 = a0 b0, t1 = a1 b1,
// c1 = (a0 + a1)(b0 + b1) - t0 - t1, c0 = t0 + v t1.
fn bnj_gen_rf12mul() -> u64 {
    let f = bnj_rbegin(896);
    let a0 = bnj_pa(1, BNJ_E6, 0);
    let a1 = bnj_pa(1, BNJ_E6, 1);
    let b0 = bnj_pa(2, BNJ_E6, 0);
    let b1 = bnj_pa(2, BNJ_E6, 1);
    let s0 = bnj_tt(BNJ_E6, 0);
    let s1 = bnj_tt(BNJ_E6, 1);
    let s2 = bnj_tt(BNJ_E6, 2);
    let s3 = bnj_tt(BNJ_E6, 3);
    bnj_c3(bnj_r_f6mul, s0, a0, b0);
    bnj_c3(bnj_r_f6mul, s1, a1, b1);
    bnj_c3(bnj_r_f6add, s2, a0, a1);
    bnj_c3(bnj_r_f6add, s3, b0, b1);
    bnj_c3(bnj_r_f6mul, s2, s2, s3);
    bnj_c3(bnj_r_f6sub, s2, s2, s0);
    bnj_c3(bnj_r_f6sub, s2, s2, s1);
    bnj_c3(bnj_r_f6v, s3, s1, 0);
    bnj_c3(bnj_r_f6add, s0, s0, s3);
    bnj_copy(bnj_pa(0, BNJ_E6, 0), s0, 24);
    bnj_copy(bnj_pa(0, BNJ_E6, 1), s2, 24);
    bnj_rend(896);
    return f;
}

// Fp12 sqr: t = a0 a1, c0 = (a0 + a1)(a0 + v a1) - t - v t, c1 = 2 t.
fn bnj_gen_rf12sqr() -> u64 {
    let f = bnj_rbegin(896);
    let a0 = bnj_pa(1, BNJ_E6, 0);
    let a1 = bnj_pa(1, BNJ_E6, 1);
    let s0 = bnj_tt(BNJ_E6, 0);
    let s1 = bnj_tt(BNJ_E6, 1);
    let s2 = bnj_tt(BNJ_E6, 2);
    let s3 = bnj_tt(BNJ_E6, 3);
    bnj_c3(bnj_r_f6mul, s0, a0, a1);
    bnj_c3(bnj_r_f6add, s1, a0, a1);
    bnj_c3(bnj_r_f6v, s2, a1, 0);
    bnj_c3(bnj_r_f6add, s2, s2, a0);
    bnj_c3(bnj_r_f6mul, s1, s1, s2);
    bnj_c3(bnj_r_f6v, s2, s0, 0);
    bnj_c3(bnj_r_f6sub, s1, s1, s0);
    bnj_c3(bnj_r_f6sub, s1, s1, s2);
    bnj_c3(bnj_r_f6add, s3, s0, s0);
    bnj_copy(bnj_pa(0, BNJ_E6, 0), s1, 24);
    bnj_copy(bnj_pa(0, BNJ_E6, 1), s3, 24);
    bnj_rend(896);
    return f;
}

// One Fp4 square of the cyclotomic squaring: d = 3 (za^2 + xi zb^2),
// d + 2 slots = 6 za zb (xi 0) or 6 xi za zb (xi 1).
fn bnj_gen_rcpair(xi: u64) -> u64 {
    let f = bnj_rbegin(384);
    let ad = bnj_r_f2add;
    let t0 = bnj_tt(BNJ_E2, 0);
    let t1 = bnj_tt(BNJ_E2, 1);
    let t2 = bnj_tt(BNJ_E2, 2);
    let t3 = bnj_tt(BNJ_E2, 3);
    bnj_c3(bnj_r_f2sqr, t0, bnj_pa(1, 0, 0), 0);
    bnj_c3(bnj_r_f2sqr, t1, bnj_pa(2, 0, 0), 0);
    bnj_c3(bnj_r_f2xi, t1, t1, 0);
    bnj_c3(ad, t0, t0, t1);
    bnj_c3(ad, t1, t0, t0);
    bnj_c3(ad, bnj_pa(0, BNJ_E2, 0), t1, t0);
    bnj_c3(bnj_r_f2mul, t2, bnj_pa(1, 0, 0), bnj_pa(2, 0, 0));
    if xi == 1 {
        bnj_c3(bnj_r_f2xi, t2, t2, 0);
    }
    bnj_c3(ad, t2, t2, t2);
    bnj_c3(ad, t3, t2, t2);
    bnj_c3(ad, bnj_pa(0, BNJ_E2, 1), t2, t3);
    bnj_rend(384);
    return f;
}

// Fp2 d = r + 2 z (sub 0) or r - 2 z (sub 1).
fn bnj_gen_r2z(sub: u64) -> u64 {
    let f = bnj_rbegin(128);
    let r2 = bnj_r_f2add;
    if sub == 1 {
        r2 = bnj_r_f2sub;
    }
    bnj_c3(r2, bnj_tt(BNJ_E2, 0), bnj_pa(1, 0, 0), bnj_pa(2, 0, 0));
    bnj_c3(r2, bnj_pa(0, 0, 0), bnj_tt(BNJ_E2, 0), bnj_pa(2, 0, 0));
    bnj_rend(128);
    return f;
}

// Cyclotomic squaring (Granger-Scott) for a in the cyclotomic subgroup:
// z0 = a, z4 = a+2, z3 = a+4, z2 = a+6, z1 = a+8, z5 = a+10 (slots); the
// three Fp4 squares first, then each output k from its own z_k only.
fn bnj_gen_rcycsqr() -> u64 {
    let f = bnj_rbegin(512);
    let p = BNJ_TK + BNJ_ST;
    let e = BNJ_E1;
    bnj_c3(bnj_r_cpair0, p, BNJ_PK, BNJ_PK + 8 * e);
    bnj_c3(bnj_r_cpair0, p + 4 * e, BNJ_PK + 6 * e, BNJ_PK + 4 * e);
    bnj_c3(bnj_r_cpair1, p + 8 * e, BNJ_PK + 2 * e, BNJ_PK + 10 * e);
    bnj_c3(bnj_r_sub2z, 0, p, BNJ_PK);
    bnj_c3(bnj_r_add2z, 8 * e, p + 2 * e, BNJ_PK + 8 * e);
    bnj_c3(bnj_r_add2z, 6 * e, p + 10 * e, BNJ_PK + 6 * e);
    bnj_c3(bnj_r_sub2z, 4 * e, p + 8 * e, BNJ_PK + 4 * e);
    bnj_c3(bnj_r_sub2z, 2 * e, p + 4 * e, BNJ_PK + 2 * e);
    bnj_c3(bnj_r_add2z, 10 * e, p + 6 * e, BNJ_PK + 10 * e);
    bnj_rend(512);
    return f;
}

// f *= l for a line l = c0 + c1 w + c3 w^3 (c0, c1, c3: Fp2 at l, l + 2,
// l + 4 slots), f = f0 + f1 w over Fp6: aa = f0 c0, bb = f1 (c1 + c3 v),
// f1 = (f0 + f1)(c0 + c1 + c3 v) - aa - bb, f0 = aa + v bb.
fn bnj_gen_rmulline() -> u64 {
    let f = bnj_rbegin(896);
    let f0 = bnj_pa(0, BNJ_E6, 0);
    let f1 = bnj_pa(0, BNJ_E6, 1);
    let c0 = BNJ_PK;
    let c1 = BNJ_PK + BNJ_E2;
    let c3 = BNJ_PK + 2 * BNJ_E2;
    let s0 = bnj_tt(BNJ_E6, 0);
    let s1 = bnj_tt(BNJ_E6, 1);
    let s2 = bnj_tt(BNJ_E6, 2);
    let ls = bnj_tt(BNJ_E6, 3);
    bnj_c3(bnj_r_f6m0, s0, f0, c0);
    bnj_c4(bnj_r_f6m01, s1, f1, c1, c3);
    bnj_c3(bnj_r_f2add, ls, c0, c1);
    bnj_c3(bnj_r_f6add, s2, f0, f1);
    bnj_c4(bnj_r_f6m01, s2, s2, ls, c3);
    bnj_c3(bnj_r_f6sub, s2, s2, s0);
    bnj_c3(bnj_r_f6sub, s2, s2, s1);
    bnj_c3(bnj_r_f6v, s1, s1, 0);
    bnj_c3(bnj_r_f6add, s0, s0, s1);
    bnj_copy(f0, s0, 24);
    bnj_copy(f1, s2, 24);
    bnj_rend(896);
    return f;
}

// d = a^p: the w-basis coefficient i (slots 0, 6, 2, 8, 4, 10) becomes
// conj(c_i) w^(i(p-1)), as crypto/bn254.tl's bn12_frob.
fn bnj_gen_rfrob() -> u64 {
    let f = bnj_rbegin(128);
    let e = BNJ_E1;
    let t = bnj_tt(BNJ_E2, 0);
    bnj_c3(bnj_r_f2conj, 0, BNJ_PK, 0);
    bnj_c3(bnj_r_f2conj, t, BNJ_PK + 6 * e, 0);
    bnj_c3(bnj_r_f2mul, 6 * e, t, BNJ_AK + BJS_GAM * e);
    bnj_c3(bnj_r_f2conj, t, BNJ_PK + 2 * e, 0);
    bnj_c3(bnj_r_f2mul, 2 * e, t, BNJ_AK + (BJS_GAM + 2) * e);
    bnj_c3(bnj_r_f2conj, t, BNJ_PK + 8 * e, 0);
    bnj_c3(bnj_r_f2mul, 8 * e, t, BNJ_AK + (BJS_GAM + 4) * e);
    bnj_c3(bnj_r_f2conj, t, BNJ_PK + 4 * e, 0);
    bnj_c3(bnj_r_f2mul, 4 * e, t, BNJ_AK + (BJS_GAM + 6) * e);
    bnj_c3(bnj_r_f2conj, t, BNJ_PK + 10 * e, 0);
    bnj_c3(bnj_r_f2mul, 10 * e, t, BNJ_AK + (BJS_GAM + 8) * e);
    bnj_rend(128);
    return f;
}

// Fp12 d = conj(a) = a0 - a1 w.
fn bnj_gen_rconj12() -> u64 {
    let f = bnj_rbegin(64);
    let i = 0;
    while i < 3 fuel 3 {
        bnj_copy(bnj_pa(0, BNJ_E2, i), bnj_pa(1, BNJ_E2, i), 8);
        bnj_c3(bnj_r_f2sub, bnj_pa(0, BNJ_E2, 3 + i), BNJ_AK + BJS_ZERO2 * BNJ_E1, bnj_pa(1, BNJ_E2, 3 + i));
        i = i + 1;
    }
    bnj_rend(64);
    return f;
}

// psi on a projective twist point: (conj(X) g1, conj(Y) g2, conj(Z)).
fn bnj_gen_rpsi() -> u64 {
    let f = bnj_rbegin(128);
    let t = bnj_tt(BNJ_E2, 0);
    bnj_c3(bnj_r_f2conj, t, bnj_pa(1, BNJ_E2, 0), 0);
    bnj_c3(bnj_r_f2mul, bnj_pa(0, BNJ_E2, 0), t, BNJ_AK + BJS_G1 * BNJ_E1);
    bnj_c3(bnj_r_f2conj, t, bnj_pa(1, BNJ_E2, 1), 0);
    bnj_c3(bnj_r_f2mul, bnj_pa(0, BNJ_E2, 1), t, BNJ_AK + BJS_G2 * BNJ_E1);
    bnj_c3(bnj_r_f2conj, bnj_pa(0, BNJ_E2, 2), bnj_pa(1, BNJ_E2, 2), 0);
    bnj_rend(128);
    return f;
}

// d = a op b over Fp (lvl 1, inline) or Fp2 (lvl 2, the Fp2 routines):
// op 0 mul, 1 add, 2 sub, 3 sqr (b unused), 4 times 3b (b unused; the
// curve constant 3b = 9, or 3b' on the twist).
fn bnj_fop(lvl: u64, op: u64, d: u64, a: u64, b: u64) -> u64 {
    if lvl == 2 {
        if op == 0 { return bnj_c3(bnj_r_f2mul, d, a, b); }
        if op == 1 { return bnj_c3(bnj_r_f2add, d, a, b); }
        if op == 2 { return bnj_c3(bnj_r_f2sub, d, a, b); }
        if op == 3 { return bnj_c3(bnj_r_f2sqr, d, a, 0); }
        return bnj_c3(bnj_r_f2mul, d, a, BNJ_AK + BJS_B3T * BNJ_E1);
    }
    let o = op;
    let bb = b;
    if o == 4 {
        bb = BNJ_AK + BJS_B3 * BNJ_E1;
        o = 0;
    }
    if o == 3 {
        bb = a;
        o = 0;
    }
    if o == 0 {
        bnj_obase(a, BNJ_RSI);
        let ab = bnj_ob;
        let ad = bnj_od;
        bnj_obase(bb, BNJ_RBX);
        bnj_mont(1, ab, ad, bnj_ob, bnj_od, 0, 0, 0, 0);
        return bnj_ostore(d);
    }
    bnj_obase(a, BNJ_RSI);
    bnj_tload(bnj_ob, bnj_od);
    bnj_obase(bb, BNJ_RBX);
    if o == 1 {
        bnj_taddmod(bnj_ob, bnj_od);
    } else {
        bnj_tsubmod(bnj_ob, bnj_od);
    }
    return bnj_ostore(d);
}

// Complete addition (Renes-Costello-Batina algorithm 7, a = 0), d = p + q,
// on projective G1 (lvl 1) or twist (lvl 2) points (X, Y, Z).
fn bnj_gen_rpadd(lvl: u64) -> u64 {
    let f = bnj_rbegin(640);
    let e = BNJ_E1 * lvl;
    let x1 = BNJ_PK;
    let y1 = BNJ_PK + e;
    let z1 = BNJ_PK + 2 * e;
    let x2 = 2 * BNJ_PK;
    let y2 = 2 * BNJ_PK + e;
    let z2 = 2 * BNJ_PK + 2 * e;
    let t0 = bnj_tt(e, 0);
    let t1 = bnj_tt(e, 1);
    let t2 = bnj_tt(e, 2);
    let t3 = bnj_tt(e, 3);
    let t4 = bnj_tt(e, 4);
    let x3 = bnj_tt(e, 5);
    let y3 = bnj_tt(e, 6);
    let z3 = bnj_tt(e, 7);
    bnj_fop(lvl, 0, t0, x1, x2);
    bnj_fop(lvl, 0, t1, y1, y2);
    bnj_fop(lvl, 0, t2, z1, z2);
    bnj_fop(lvl, 1, t3, x1, y1);
    bnj_fop(lvl, 1, t4, x2, y2);
    bnj_fop(lvl, 0, t3, t3, t4);
    bnj_fop(lvl, 1, t4, t0, t1);
    bnj_fop(lvl, 2, t3, t3, t4);
    bnj_fop(lvl, 1, t4, y1, z1);
    bnj_fop(lvl, 1, x3, y2, z2);
    bnj_fop(lvl, 0, t4, t4, x3);
    bnj_fop(lvl, 1, x3, t1, t2);
    bnj_fop(lvl, 2, t4, t4, x3);
    bnj_fop(lvl, 1, x3, x1, z1);
    bnj_fop(lvl, 1, y3, x2, z2);
    bnj_fop(lvl, 0, x3, x3, y3);
    bnj_fop(lvl, 1, y3, t0, t2);
    bnj_fop(lvl, 2, y3, x3, y3);
    bnj_fop(lvl, 1, x3, t0, t0);
    bnj_fop(lvl, 1, t0, x3, t0);
    bnj_fop(lvl, 4, t2, t2, 0);
    bnj_fop(lvl, 1, z3, t1, t2);
    bnj_fop(lvl, 2, t1, t1, t2);
    bnj_fop(lvl, 4, y3, y3, 0);
    bnj_fop(lvl, 0, x3, t4, y3);
    bnj_fop(lvl, 0, t2, t3, t1);
    bnj_fop(lvl, 2, x3, t2, x3);
    bnj_fop(lvl, 0, y3, y3, t0);
    bnj_fop(lvl, 0, t1, t1, z3);
    bnj_fop(lvl, 1, y3, t1, y3);
    bnj_fop(lvl, 0, t0, t0, t3);
    bnj_fop(lvl, 0, z3, z3, t4);
    bnj_fop(lvl, 1, z3, z3, t0);
    bnj_copy(0, x3, 12 * lvl);
    bnj_rend(640);
    return f;
}

// Complete doubling (Renes-Costello-Batina algorithm 9, a = 0).
fn bnj_gen_rpdbl(lvl: u64) -> u64 {
    let f = bnj_rbegin(640);
    let e = BNJ_E1 * lvl;
    let x = BNJ_PK;
    let y = BNJ_PK + e;
    let z = BNJ_PK + 2 * e;
    let t0 = bnj_tt(e, 0);
    let t1 = bnj_tt(e, 1);
    let t2 = bnj_tt(e, 2);
    let x3 = bnj_tt(e, 5);
    let y3 = bnj_tt(e, 6);
    let z3 = bnj_tt(e, 7);
    bnj_fop(lvl, 3, t0, y, 0);
    bnj_fop(lvl, 1, z3, t0, t0);
    bnj_fop(lvl, 1, z3, z3, z3);
    bnj_fop(lvl, 1, z3, z3, z3);
    bnj_fop(lvl, 0, t1, y, z);
    bnj_fop(lvl, 3, t2, z, 0);
    bnj_fop(lvl, 4, t2, t2, 0);
    bnj_fop(lvl, 0, x3, t2, z3);
    bnj_fop(lvl, 1, y3, t0, t2);
    bnj_fop(lvl, 0, z3, t1, z3);
    bnj_fop(lvl, 1, t1, t2, t2);
    bnj_fop(lvl, 1, t2, t1, t2);
    bnj_fop(lvl, 2, t0, t0, t2);
    bnj_fop(lvl, 0, y3, t0, y3);
    bnj_fop(lvl, 1, y3, x3, y3);
    bnj_fop(lvl, 0, t1, x, y);
    bnj_fop(lvl, 0, x3, t0, t1);
    bnj_fop(lvl, 1, x3, x3, x3);
    bnj_copy(0, x3, 12 * lvl);
    bnj_rend(640);
    return f;
}

// Miller doubling step on state s (rsi) as crypto/bn254.tl's bn_ml_dbl:
// T = 2T (Jacobian), f (rdi) *= the tangent line at P,
// l = (Z3 ZZ) yP + (-(E ZZ) xP) w + (E X - 2B) w^3.
fn bnj_gen_rmldbl() -> u64 {
    let f = bnj_rbegin(704);
    let e = BNJ_E2;
    let s = BNJ_PK;
    let x = s;
    let y = s + e;
    let z = s + 2 * e;
    let xp = s + 6 * BNJ_E1;
    let yp = s + 7 * BNJ_E1;
    let l = s + 16 * BNJ_E1;
    let ta = bnj_tt(e, 0);
    let tb = bnj_tt(e, 1);
    let tc = bnj_tt(e, 2);
    let td = bnj_tt(e, 3);
    let te = bnj_tt(e, 4);
    let tf = bnj_tt(e, 5);
    let tz = bnj_tt(e, 6);
    let z3 = bnj_tt(e, 7);
    let tm = bnj_tt(e, 8);
    let m = bnj_r_f2mul;
    let ad = bnj_r_f2add;
    let sb = bnj_r_f2sub;
    let sq = bnj_r_f2sqr;
    bnj_c3(sq, ta, x, 0);            // A = X^2
    bnj_c3(sq, tb, y, 0);            // B = Y^2
    bnj_c3(sq, tc, tb, 0);           // C = B^2
    bnj_c3(ad, td, x, tb);
    bnj_c3(sq, td, td, 0);
    bnj_c3(sb, td, td, ta);
    bnj_c3(sb, td, td, tc);
    bnj_c3(ad, td, td, td);          // D
    bnj_c3(ad, te, ta, ta);
    bnj_c3(ad, te, te, ta);          // E = 3A
    bnj_c3(sq, tf, te, 0);           // F = E^2
    bnj_c3(sq, tz, z, 0);            // ZZ
    bnj_c3(m, z3, y, z);
    bnj_c3(ad, z3, z3, z3);          // Z3 = 2YZ
    bnj_c3(m, tm, z3, tz);
    bnj_c3(bnj_r_f2mfp, l, tm, yp);
    bnj_c3(m, tm, te, tz);
    bnj_c3(bnj_r_f2mfp, tm, tm, xp);
    bnj_c3(sb, l + e, BNJ_AK + BJS_ZERO2 * BNJ_E1, tm);
    bnj_c3(m, tm, te, x);
    bnj_c3(sb, tm, tm, tb);
    bnj_c3(sb, l + 2 * e, tm, tb);
    bnj_c3(bnj_r_mulline, 0, l, 0);
    bnj_c3(sb, x, tf, td);
    bnj_c3(sb, x, x, td);            // X3 = F - 2D
    bnj_c3(sb, td, td, x);
    bnj_c3(m, td, te, td);
    bnj_c3(ad, tc, tc, tc);
    bnj_c3(ad, tc, tc, tc);
    bnj_c3(ad, tc, tc, tc);
    bnj_c3(sb, y, td, tc);           // Y3 = E (D - X3) - 8C
    bnj_copy(z, z3, 8);
    bnj_rend(704);
    return f;
}

// Miller addition step on state s (rsi) with the affine point q (rbx), as
// crypto/bn254.tl's bn_ml_add: T = T + q, f (rdi) *= the chord at P,
// l = Z3 yP + (-R xP) w + (R xQ - yQ Z3) w^3.
fn bnj_gen_rmladd() -> u64 {
    let f = bnj_rbegin(704);
    let e = BNJ_E2;
    let s = BNJ_PK;
    let x = s;
    let y = s + e;
    let z = s + 2 * e;
    let xp = s + 6 * BNJ_E1;
    let yp = s + 7 * BNJ_E1;
    let l = s + 16 * BNJ_E1;
    let xq = 2 * BNJ_PK;
    let yq = 2 * BNJ_PK + e;
    let tz = bnj_tt(e, 0);
    let th = bnj_tt(e, 1);
    let tr = bnj_tt(e, 2);
    let z3 = bnj_tt(e, 3);
    let tm = bnj_tt(e, 4);
    let hh = bnj_tt(e, 5);
    let h3 = bnj_tt(e, 6);
    let tv = bnj_tt(e, 7);
    let x3 = bnj_tt(e, 8);
    let m = bnj_r_f2mul;
    let sb = bnj_r_f2sub;
    bnj_c3(bnj_r_f2sqr, tz, z, 0);   // ZZ
    bnj_c3(m, th, xq, tz);
    bnj_c3(sb, th, th, x);           // H = xQ ZZ - X
    bnj_c3(m, tr, yq, z);
    bnj_c3(m, tr, tr, tz);
    bnj_c3(sb, tr, tr, y);           // R = yQ Z ZZ - Y
    bnj_c3(m, z3, z, th);            // Z3 = Z H
    bnj_c3(bnj_r_f2mfp, l, z3, yp);
    bnj_c3(bnj_r_f2mfp, tm, tr, xp);
    bnj_c3(sb, l + e, BNJ_AK + BJS_ZERO2 * BNJ_E1, tm);
    bnj_c3(m, tm, tr, xq);
    bnj_c3(m, hh, yq, z3);
    bnj_c3(sb, l + 2 * e, tm, hh);
    bnj_c3(bnj_r_mulline, 0, l, 0);
    bnj_c3(bnj_r_f2sqr, hh, th, 0);  // HH
    bnj_c3(m, h3, th, hh);           // HHH
    bnj_c3(m, tv, x, hh);            // V = X HH
    bnj_c3(bnj_r_f2sqr, x3, tr, 0);
    bnj_c3(sb, x3, x3, h3);
    bnj_c3(sb, x3, x3, tv);
    bnj_c3(sb, x3, x3, tv);          // X3
    bnj_c3(sb, tv, tv, x3);
    bnj_c3(m, tv, tr, tv);
    bnj_c3(m, h3, y, h3);
    bnj_c3(sb, y, tv, h3);           // Y3
    bnj_copy(x, x3, 8);
    bnj_copy(z, z3, 8);
    bnj_rend(704);
    return f;
}

// An entry for call2 around routine r: saves rbx rbp r12..r15; rdi = the
// address of slot rdi; rsi, rbx = the addresses of the slots in rsi's
// 16-bit fields 0, 1 (n - 1 of them); call r; restore; ret.
fn bnj_entry(n: u64, r: u64) -> u64 {
    let f = bnj_code + bnj_pos;
    bnj_push(BNJ_RBX);
    bnj_push(BNJ_RBP);
    bnj_push(12);
    bnj_push(13);
    bnj_push(14);
    bnj_push(15);
    bnj_movi(BNJ_RAX, bufaddr(bnj_m));
    bnj_imuli(BNJ_RDI, BNJ_RDI, BNJ_E1);
    bnj_alu(BNJ_ADD, BNJ_RDI, BNJ_RAX);
    if n == 3 {
        bnj_mov(BNJ_RBX, BNJ_RSI);
        bnj_shri(BNJ_RBX, 16);
        bnj_immop(4, BNJ_RBX, 0xffff);
        bnj_imuli(BNJ_RBX, BNJ_RBX, BNJ_E1);
        bnj_alu(BNJ_ADD, BNJ_RBX, BNJ_RAX);
    }
    bnj_immop(4, BNJ_RSI, 0xffff);
    bnj_imuli(BNJ_RSI, BNJ_RSI, BNJ_E1);
    bnj_alu(BNJ_ADD, BNJ_RSI, BNJ_RAX);
    bnj_call(r);
    bnj_pop(15);
    bnj_pop(14);
    bnj_pop(13);
    bnj_pop(12);
    bnj_pop(BNJ_RBP);
    bnj_pop(BNJ_RBX);
    bnj_b(0xc3);
    return f;
}

// mprotect(2) of the page: prot 5 (read + exec) while generated code runs, 3
// (read + write) while it is written.
@trusted("mprotect(2) of the BNJ_PAGE-byte page p (bnj_code, rt_mmap's mapping of BNJ_PAGE bytes) to prot 5 (read + exec) or 3 (read + write): the page stays mapped, so its span holds; bnj_b writes it only between a prot 3 and the next prot 5, and bnj_init's prot 5 is the last")
fn bnj_protect(p: u64, prot: u64) -> u64 {
    mprotect(p, BNJ_PAGE, prot);
    return 0;
}

// cpuid leaf 7's ebx (0 when the CPU has no leaf 7), through a probe
// written at the page start: f(leaf, out) stores eax ebx ecx edx at out.
fn bnj_cpuid7_ebx() -> u64 {
    // wasm has no cpuid (and no JIT): no features, the portable path
    if TL_WASM != 0 {
        return 0;
    }
    let p = bufaddr(bnj_cpu);
    bnj_pos = 0;
    // push rbx; mov eax, edi; xor ecx, ecx; cpuid; mov [rsi], eax;
    // mov [rsi + 4], ebx; mov [rsi + 8], ecx; mov [rsi + 12], edx;
    // pop rbx; ret
    bnj_b(0x53);
    bnj_b(0x89);
    bnj_b(0xf8);
    bnj_b(0x31);
    bnj_b(0xc9);
    bnj_b(0x0f);
    bnj_b(0xa2);
    bnj_b(0x89);
    bnj_b(0x06);
    bnj_b(0x89);
    bnj_b(0x5e);
    bnj_b(0x04);
    bnj_b(0x89);
    bnj_b(0x4e);
    bnj_b(0x08);
    bnj_b(0x89);
    bnj_b(0x56);
    bnj_b(0x0c);
    bnj_b(0x5b);
    bnj_b(0xc3);
    bnj_protect(bnj_code, 5);
    rt_call2(bnj_code, 0, p);
    let r = 0;
    if load8(p) >= 7 || load8(p + 1) != 0 {
        rt_call2(bnj_code, 7, p);
        r = load8(p + 4) | (load8(p + 5) << 8) | (load8(p + 6) << 16) | (load8(p + 7) << 24);
    }
    bnj_protect(bnj_code, 3);
    return r;
}

// ---- tl-side slot access ----

fn bnj_w(s: u64, i: u64) -> u64 {
    return load64(bufaddr(bnj_m) + 32 * s + 8 * i);
}

fn bnj_setw(s: u64, i: u64, v: u64) -> u64 {
    store64(bufaddr(bnj_m) + 32 * s + 8 * i, v);
    return 0;
}

// Copy n slots (n <= 12).
@pre(d < BJS_N && a < BJS_N && n <= 12)
fn bnj_cp(d: u64, a: u64, n: u64) -> u64 {
    let w = 4 * n;
    let i = 0;
    while i < w fuel 48 {
        store64(bufaddr(bnj_m) + 32 * d + 8 * i, load64(bufaddr(bnj_m) + 32 * a + 8 * i));
        i = i + 1;
    }
    return 0;
}

// 1 when slots a and b (n each) hold the same limbs.
@pre(a < BJS_N && b < BJS_N && n <= 12)
fn bnj_eqn(a: u64, b: u64, n: u64) -> u64 {
    let w = 4 * n;
    let i = 0;
    while i < w fuel 48 {
        if load64(bufaddr(bnj_m) + 32 * a + 8 * i) != load64(bufaddr(bnj_m) + 32 * b + 8 * i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

@pre(a < BJS_N && n <= 12)
fn bnj_is0(a: u64, n: u64) -> u64 {
    let w = 4 * n;
    let i = 0;
    while i < w fuel 48 {
        if load64(bufaddr(bnj_m) + 32 * a + 8 * i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn bnj_mul(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_mul, d, a | (b << 16));
}

fn bnj_add(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_add, d, a | (b << 16));
}

fn bnj_sub(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_sub, d, a | (b << 16));
}

fn bnj_f2add(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_f2add, d, a | (b << 16));
}

fn bnj_f2sub(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_f2sub, d, a | (b << 16));
}

fn bnj_f2mul(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_f2mul, d, a | (b << 16));
}

fn bnj_f2sqr(d: u64, a: u64) -> u64 {
    return rt_call2(bnj_f_f2sqr, d, a);
}

fn bnj_f2xi(d: u64, a: u64) -> u64 {
    return rt_call2(bnj_f_f2xi, d, a);
}

fn bnj_f6sub(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_f6sub, d, a | (b << 16));
}

fn bnj_f6v(d: u64, a: u64) -> u64 {
    return rt_call2(bnj_f_f6v, d, a);
}

fn bnj_f6mul(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_f6mul, d, a | (b << 16));
}

fn bnj_f12mul(d: u64, a: u64, b: u64) -> u64 {
    return rt_call2(bnj_f_f12mul, d, a | (b << 16));
}

fn bnj_cyc(d: u64, a: u64) -> u64 {
    return rt_call2(bnj_f_cycsqr, d, a);
}

fn bnj_frob(d: u64, a: u64) -> u64 {
    return rt_call2(bnj_f_frob, d, a);
}

fn bnj_conj12(d: u64, a: u64) -> u64 {
    return rt_call2(bnj_f_conj12, d, a);
}

// ---- conversions, inversion ----

// Slot d = the 32 big-endian bytes at addr in Montgomery form; 0 if >= p.
fn bnj_from_be(d: u64, addr: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        let v = 0;
        let j = 0;
        while j < 8 fuel 8 {
            v = (v << 8) | load8(addr + 8 * (3 - i) + j);
            j = j + 1;
        }
        bnj_setw(d, i, v);
        i = i + 1;
    }
    let w3 = bnj_w(d, 3);
    let w2 = bnj_w(d, 2);
    let w1 = bnj_w(d, 1);
    let w0 = bnj_w(d, 0);
    let lt = 0;
    if w3 < BNJ_P3 {
        lt = 1;
    } else if w3 == BNJ_P3 {
        if w2 < BNJ_P2 {
            lt = 1;
        } else if w2 == BNJ_P2 {
            if w1 < BNJ_P1 {
                lt = 1;
            } else if w1 == BNJ_P1 {
                if w0 < BNJ_P0 {
                    lt = 1;
                }
            }
        }
    }
    if lt == 0 {
        return 0;
    }
    bnj_mul(d, d, BJS_R2);
    return 1;
}

// The 32 big-endian bytes of Montgomery slot a at addr.
fn bnj_to_be(addr: u64, a: u64) -> u64 {
    bnj_mul(BJS_T, a, BJS_RAW1);
    let i = 0;
    while i < 4 fuel 4 {
        let v = bnj_w(BJS_T, 3 - i);
        let j = 0;
        while j < 8 fuel 8 {
            store8(addr + 8 * i + j, (v >> (56 - 8 * j)) & 255);
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}

// d = a^(p-2) = 1/a (0 for 0). Uses BJS_T+1, BJS_T+2.
fn bnj_inv(d: u64, a: u64) -> u64 {
    let x = BJS_T + 1;
    let b = BJS_T + 2;
    bnj_cp(b, a, 1);
    bnj_cp(x, BJS_ONE, 1);
    let i = 0;
    while i < 4 fuel 4 {
        let w = BNJ_P3;
        if i == 1 {
            w = BNJ_P2;
        }
        if i == 2 {
            w = BNJ_P1;
        }
        if i == 3 {
            w = BNJ_P0 - 2;
        }
        let k = 0;
        while k < 64 fuel 64 {
            bnj_mul(x, x, x);
            if ((w >> (63 - k)) & 1) == 1 {
                bnj_mul(x, x, b);
            }
            k = k + 1;
        }
        i = i + 1;
    }
    bnj_cp(d, x, 1);
    return 0;
}

// Fp2 inverse: (a0 - a1 i) / (a0^2 + a1^2). Uses BJS_T+3 .. +5.
fn bnj_f2inv(d: u64, a: u64) -> u64 {
    let t = BJS_T + 3;
    bnj_mul(t, a, a);
    bnj_mul(t + 1, a + 1, a + 1);
    bnj_add(t, t, t + 1);
    bnj_inv(t, t);
    bnj_mul(d, a, t);
    bnj_mul(t + 2, a + 1, t);
    bnj_sub(d + 1, BJS_ZERO, t + 2);
    return 0;
}

// Fp6 inverse as crypto/bn254.tl's bn6_inv. Uses BJS_INV+24 .. +35.
fn bnj_f6inv(d: u64, a: u64) -> u64 {
    let t = BJS_INV + 24;
    bnj_f2sqr(t, a);
    bnj_f2mul(t + 6, a + 2, a + 4);
    bnj_f2xi(t + 6, t + 6);
    bnj_f2sub(t, t, t + 6);
    bnj_f2sqr(t + 2, a + 4);
    bnj_f2xi(t + 2, t + 2);
    bnj_f2mul(t + 6, a, a + 2);
    bnj_f2sub(t + 2, t + 2, t + 6);
    bnj_f2sqr(t + 4, a + 2);
    bnj_f2mul(t + 6, a, a + 4);
    bnj_f2sub(t + 4, t + 4, t + 6);
    bnj_f2mul(t + 6, a + 4, t + 2);
    bnj_f2mul(t + 8, a + 2, t + 4);
    bnj_f2add(t + 6, t + 6, t + 8);
    bnj_f2xi(t + 6, t + 6);
    bnj_f2mul(t + 8, a, t);
    bnj_f2add(t + 6, t + 6, t + 8);
    bnj_f2inv(t + 10, t + 6);
    bnj_f2mul(d, t, t + 10);
    bnj_f2mul(d + 2, t + 2, t + 10);
    bnj_f2mul(d + 4, t + 4, t + 10);
    return 0;
}

// Fp12 inverse as crypto/bn254.tl's bn12_inv (d must not alias a). Uses
// BJS_INV .. +23.
fn bnj_f12inv(d: u64, a: u64) -> u64 {
    let t = BJS_INV;
    bnj_f6mul(t, a, a);
    bnj_f6mul(t + 6, a + 6, a + 6);
    bnj_f6v(t + 6, t + 6);
    bnj_f6sub(t, t, t + 6);
    bnj_f6inv(t + 12, t);
    bnj_f6mul(d, a, t + 12);
    bnj_f6mul(t + 18, a + 6, t + 12);
    bnj_f2sub(d + 6, BJS_ZERO2, t + 18);
    bnj_f2sub(d + 8, BJS_ZERO2, t + 20);
    bnj_f2sub(d + 10, BJS_ZERO2, t + 22);
    return 0;
}

// d = a^u for a cyclotomic a (d must not alias a).
fn bnj_pow_u(d: u64, a: u64) -> u64 {
    bnj_cp(d, a, 12);
    let i = 1;
    while i < 63 fuel 63 {
        bnj_cyc(d, d);
        if ((BNJ_U >> (62 - i)) & 1) == 1 {
            bnj_f12mul(d, d, a);
        }
        i = i + 1;
    }
    return 0;
}

// f = f^((p^12-1)/r) up to a power coprime to r, as crypto/bn254.tl's
// bn_final_exp (the hard part's squarings cyclotomic). Uses BJS_FE .. +215.
fn bnj_final_exp(f: u64) -> u64 {
    let e = BJS_FE;
    let t1 = e;
    let t2 = e + 12;
    let fp = e + 24;
    let fp2 = e + 36;
    let fp3 = e + 48;
    let fu = e + 60;
    let fu2 = e + 72;
    let fu3 = e + 84;
    let y3 = e + 96;
    let fu2p = e + 108;
    let fu3p = e + 120;
    let y2 = e + 132;
    let y0 = e + 144;
    let y1 = e + 156;
    let y5 = e + 168;
    let y4 = e + 180;
    let y6 = e + 192;
    let t0 = e + 204;
    bnj_f12inv(t2, f);
    bnj_conj12(t1, f);
    bnj_f12mul(t1, t1, t2);
    bnj_frob(t2, t1);
    bnj_frob(t2, t2);
    bnj_f12mul(t1, t1, t2);
    bnj_frob(fp, t1);
    bnj_frob(fp2, fp);
    bnj_frob(fp3, fp2);
    bnj_pow_u(fu, t1);
    bnj_pow_u(fu2, fu);
    bnj_pow_u(fu3, fu2);
    bnj_frob(y3, fu);
    bnj_frob(fu2p, fu2);
    bnj_frob(fu3p, fu3);
    bnj_frob(y2, fu2p);
    bnj_f12mul(y0, fp, fp2);
    bnj_f12mul(y0, y0, fp3);
    bnj_conj12(y1, t1);
    bnj_conj12(y5, fu2);
    bnj_conj12(y3, y3);
    bnj_f12mul(y4, fu, fu2p);
    bnj_conj12(y4, y4);
    bnj_f12mul(y6, fu3, fu3p);
    bnj_conj12(y6, y6);
    bnj_cyc(t0, y6);
    bnj_f12mul(t0, t0, y4);
    bnj_f12mul(t0, t0, y5);
    bnj_f12mul(t1, y3, y5);
    bnj_f12mul(t1, t1, t0);
    bnj_f12mul(t0, t0, y2);
    bnj_cyc(t1, t1);
    bnj_f12mul(t1, t1, t0);
    bnj_cyc(t1, t1);
    bnj_f12mul(t0, t1, y1);
    bnj_f12mul(t1, t1, y0);
    bnj_cyc(t0, t0);
    bnj_f12mul(t0, t0, t1);
    bnj_cp(f, t0, 12);
    return 0;
}

// ---- setup ----

// Raw slot d = the 64 hex digits of crypto/bn254.tl's constant k.
fn bnj_khex(d: u64, k: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        let v = 0;
        let j = 0;
        while j < 16 fuel 16 {
            v = (v << 4) | bn_hexval(bn_khex[k * 64 + 16 * (3 - i) + j]);
            j = j + 1;
        }
        bnj_setw(d, i, v);
        i = i + 1;
    }
    return 0;
}

// Names the page's routines and entries in the perf map (jit_map.tl).
var bnj_jm_names: [u8; 823] = "bn254_mul bn254_add bn254_sub bn254_f2add bn254_f2sub bn254_f2mul bn254_f2sqr bn254_f2xi bn254_f2mfp bn254_f2conj bn254_f6add bn254_f6sub bn254_f6v bn254_f6mul bn254_f6m01 bn254_f6m0 bn254_f12mul bn254_f12sqr bn254_cpair0 bn254_cpair1 bn254_add2z bn254_sub2z bn254_cycsqr bn254_mulline bn254_frob bn254_conj12 bn254_psi bn254_g1add bn254_g1dbl bn254_g2add bn254_g2dbl bn254_mldbl bn254_mladd bn254_mul_entry bn254_add_entry bn254_sub_entry bn254_f2add_entry bn254_f2sub_entry bn254_f2mul_entry bn254_f2sqr_entry bn254_f2xi_entry bn254_f6add_entry bn254_f6sub_entry bn254_f6v_entry bn254_f6mul_entry bn254_f12mul_entry bn254_f12sqr_entry bn254_cycsqr_entry bn254_frob_entry bn254_conj12_entry bn254_psi_entry bn254_g1add_entry bn254_g1dbl_entry bn254_g2add_entry bn254_g2dbl_entry bn254_mldbl_entry bn254_mladd_entry";

fn bnj_jm() -> u64 {
    // a mapped page lies below 2^47 (jm_page's contract)
    if bnj_code >= 0x800000000000 {
        return 0;
    }
    jm_mark(bnj_r_mul);
    jm_mark(bnj_r_add);
    jm_mark(bnj_r_sub);
    jm_mark(bnj_r_f2add);
    jm_mark(bnj_r_f2sub);
    jm_mark(bnj_r_f2mul);
    jm_mark(bnj_r_f2sqr);
    jm_mark(bnj_r_f2xi);
    jm_mark(bnj_r_f2mfp);
    jm_mark(bnj_r_f2conj);
    jm_mark(bnj_r_f6add);
    jm_mark(bnj_r_f6sub);
    jm_mark(bnj_r_f6v);
    jm_mark(bnj_r_f6mul);
    jm_mark(bnj_r_f6m01);
    jm_mark(bnj_r_f6m0);
    jm_mark(bnj_r_f12mul);
    jm_mark(bnj_r_f12sqr);
    jm_mark(bnj_r_cpair0);
    jm_mark(bnj_r_cpair1);
    jm_mark(bnj_r_add2z);
    jm_mark(bnj_r_sub2z);
    jm_mark(bnj_r_cycsqr);
    jm_mark(bnj_r_mulline);
    jm_mark(bnj_r_frob);
    jm_mark(bnj_r_conj12);
    jm_mark(bnj_r_psi);
    jm_mark(bnj_r_g1add);
    jm_mark(bnj_r_g1dbl);
    jm_mark(bnj_r_g2add);
    jm_mark(bnj_r_g2dbl);
    jm_mark(bnj_r_mldbl);
    jm_mark(bnj_r_mladd);
    jm_mark(wsub(bnj_f_mul, bnj_code));
    jm_mark(wsub(bnj_f_add, bnj_code));
    jm_mark(wsub(bnj_f_sub, bnj_code));
    jm_mark(wsub(bnj_f_f2add, bnj_code));
    jm_mark(wsub(bnj_f_f2sub, bnj_code));
    jm_mark(wsub(bnj_f_f2mul, bnj_code));
    jm_mark(wsub(bnj_f_f2sqr, bnj_code));
    jm_mark(wsub(bnj_f_f2xi, bnj_code));
    jm_mark(wsub(bnj_f_f6add, bnj_code));
    jm_mark(wsub(bnj_f_f6sub, bnj_code));
    jm_mark(wsub(bnj_f_f6v, bnj_code));
    jm_mark(wsub(bnj_f_f6mul, bnj_code));
    jm_mark(wsub(bnj_f_f12mul, bnj_code));
    jm_mark(wsub(bnj_f_f12sqr, bnj_code));
    jm_mark(wsub(bnj_f_cycsqr, bnj_code));
    jm_mark(wsub(bnj_f_frob, bnj_code));
    jm_mark(wsub(bnj_f_conj12, bnj_code));
    jm_mark(wsub(bnj_f_psi, bnj_code));
    jm_mark(wsub(bnj_f_g1add, bnj_code));
    jm_mark(wsub(bnj_f_g1dbl, bnj_code));
    jm_mark(wsub(bnj_f_g2add, bnj_code));
    jm_mark(wsub(bnj_f_g2dbl, bnj_code));
    jm_mark(wsub(bnj_f_mldbl, bnj_code));
    jm_mark(wsub(bnj_f_mladd, bnj_code));
    return jm_page(bnj_code, bnj_pos, bufaddr(bnj_jm_names));
}

// Writes the page once when the CPU has BMI2 (leaf 7 ebx bit 8) and ADX
// (bit 19), then sets bnj_on; returns bnj_on.
@once fn bnj_init() -> u64 {
    if bnj_tried != 0 {
        return bnj_on;
    }
    bnj_tried = 1;
    bnj_code = rt_mmap(BNJ_PAGE);
    let b7 = bnj_cpuid7_ebx();
    if ((b7 >> 8) & 1) == 0 || ((b7 >> 19) & 1) == 0 {
        return 0;
    }
    bnj_pos = 0;
    bnj_q64(BNJ_P0);
    bnj_q64(BNJ_P1);
    bnj_q64(BNJ_P2);
    bnj_q64(BNJ_P3);
    bnj_q64(0);
    bnj_q64(BNJ_N0);
    bnj_pos = 64;
    bnj_r_mul = bnj_gen_rmul();
    bnj_r_add = bnj_gen_raddsub(0, 1);
    bnj_r_sub = bnj_gen_raddsub(1, 1);
    bnj_r_f2add = bnj_gen_raddsub(0, 2);
    bnj_r_f2sub = bnj_gen_raddsub(1, 2);
    bnj_r_f2mul = bnj_gen_rf2mul();
    bnj_r_f2sqr = bnj_gen_rf2sqr();
    bnj_r_f2xi = bnj_gen_rf2xi();
    bnj_r_f2mfp = bnj_gen_rf2mfp();
    bnj_r_f2conj = bnj_gen_rf2conj();
    bnj_r_f6add = bnj_gen_rf6lin(bnj_r_f2add);
    bnj_r_f6sub = bnj_gen_rf6lin(bnj_r_f2sub);
    bnj_r_f6v = bnj_gen_rf6v();
    bnj_r_f6mul = bnj_gen_rf6mul(0);
    bnj_r_f6m01 = bnj_gen_rf6mul(1);
    bnj_r_f6m0 = bnj_gen_rf6mul(2);
    bnj_r_f12mul = bnj_gen_rf12mul();
    bnj_r_f12sqr = bnj_gen_rf12sqr();
    bnj_r_cpair0 = bnj_gen_rcpair(0);
    bnj_r_cpair1 = bnj_gen_rcpair(1);
    bnj_r_add2z = bnj_gen_r2z(0);
    bnj_r_sub2z = bnj_gen_r2z(1);
    bnj_r_cycsqr = bnj_gen_rcycsqr();
    bnj_r_mulline = bnj_gen_rmulline();
    bnj_r_frob = bnj_gen_rfrob();
    bnj_r_conj12 = bnj_gen_rconj12();
    bnj_r_psi = bnj_gen_rpsi();
    bnj_r_g1add = bnj_gen_rpadd(1);
    bnj_r_g1dbl = bnj_gen_rpdbl(1);
    bnj_r_g2add = bnj_gen_rpadd(2);
    bnj_r_g2dbl = bnj_gen_rpdbl(2);
    bnj_r_mldbl = bnj_gen_rmldbl();
    bnj_r_mladd = bnj_gen_rmladd();
    bnj_f_mul = bnj_entry(3, bnj_r_mul);
    bnj_f_add = bnj_entry(3, bnj_r_add);
    bnj_f_sub = bnj_entry(3, bnj_r_sub);
    bnj_f_f2add = bnj_entry(3, bnj_r_f2add);
    bnj_f_f2sub = bnj_entry(3, bnj_r_f2sub);
    bnj_f_f2mul = bnj_entry(3, bnj_r_f2mul);
    bnj_f_f2sqr = bnj_entry(2, bnj_r_f2sqr);
    bnj_f_f2xi = bnj_entry(2, bnj_r_f2xi);
    bnj_f_f6add = bnj_entry(3, bnj_r_f6add);
    bnj_f_f6sub = bnj_entry(3, bnj_r_f6sub);
    bnj_f_f6v = bnj_entry(2, bnj_r_f6v);
    bnj_f_f6mul = bnj_entry(3, bnj_r_f6mul);
    bnj_f_f12mul = bnj_entry(3, bnj_r_f12mul);
    bnj_f_f12sqr = bnj_entry(2, bnj_r_f12sqr);
    bnj_f_cycsqr = bnj_entry(2, bnj_r_cycsqr);
    bnj_f_frob = bnj_entry(2, bnj_r_frob);
    bnj_f_conj12 = bnj_entry(2, bnj_r_conj12);
    bnj_f_psi = bnj_entry(2, bnj_r_psi);
    bnj_f_g1add = bnj_entry(3, bnj_r_g1add);
    bnj_f_g1dbl = bnj_entry(2, bnj_r_g1dbl);
    bnj_f_g2add = bnj_entry(3, bnj_r_g2add);
    bnj_f_g2dbl = bnj_entry(2, bnj_r_g2dbl);
    bnj_f_mldbl = bnj_entry(2, bnj_r_mldbl);
    bnj_f_mladd = bnj_entry(3, bnj_r_mladd);
    if jm_on() == 1 {
        bnj_jm();
    }
    bnj_protect(bnj_code, 5);
    // constants: R^2, 0, raw 1, then the curve and tower constants in
    // Montgomery form (crypto/bn254.tl's raw K_* times R^2)
    bnj_setw(BJS_R2, 0, BNJ_R20);
    bnj_setw(BJS_R2, 1, BNJ_R21);
    bnj_setw(BJS_R2, 2, BNJ_R22);
    bnj_setw(BJS_R2, 3, BNJ_R23);
    let i = 0;
    while i < 4 fuel 4 {
        bnj_setw(BJS_ZERO, i, 0);
        bnj_setw(BJS_RAW1, i, 0);
        i = i + 1;
    }
    bnj_setw(BJS_RAW1, 0, 1);
    bnj_mul(BJS_ONE, BJS_RAW1, BJS_R2);
    bnj_add(BJS_B1, BJS_ONE, BJS_ONE);
    bnj_add(BJS_B1, BJS_B1, BJS_ONE);
    bnj_add(BJS_B3, BJS_B1, BJS_B1);
    bnj_add(BJS_B3, BJS_B3, BJS_B1);
    i = 0;
    while i < 2 fuel 2 {
        bnj_khex(BJS_B2 + i, BK_B2 + i);
        bnj_mul(BJS_B2 + i, BJS_B2 + i, BJS_R2);
        bnj_khex(BJS_G1 + i, BK_G1 + i);
        bnj_mul(BJS_G1 + i, BJS_G1 + i, BJS_R2);
        bnj_khex(BJS_G2 + i, BK_G2 + i);
        bnj_mul(BJS_G2 + i, BJS_G2 + i, BJS_R2);
        i = i + 1;
    }
    i = 0;
    while i < 10 fuel 10 {
        bnj_khex(BJS_GAM + i, BK_GAM + i);
        bnj_mul(BJS_GAM + i, BJS_GAM + i, BJS_R2);
        i = i + 1;
    }
    bnj_f2add(BJS_B3T, BJS_B2, BJS_B2);
    bnj_f2add(BJS_B3T, BJS_B3T, BJS_B2);
    bnj_cp(BJS_ZERO2, BJS_ZERO, 1);
    bnj_cp(BJS_ZERO2 + 1, BJS_ZERO, 1);
    bnj_cp(BJS_ONE2, BJS_ONE, 1);
    bnj_cp(BJS_ONE2 + 1, BJS_ZERO, 1);
    bnj_on = 1;
    return 1;
}

// 1 when the precompiles run here (bnj_off clear and the page built).
fn bnj_ready() -> u64 {
    if bnj_off == 1 {
        return 0;
    }
    return bnj_init();
}

// ---- precompiles (crypto/bn254_precompile.tl's contracts) ----

// bnj_bb[0..m) = in[s..s+m) with bytes at or past n read as zero.
@span(inp, n) @pre(s <= 192000000 && m <= 192)
fn bnj_load(inp: u64, n: u64, s: u64, m: u64) -> u64 {
    let i = 0;
    while i < m fuel 192 {
        let b = 0;
        let q = s + i;
        if q < n {
            b = load8(inp + q);
        }
        store8(bufaddr(bnj_bb) + i, b);
        i = i + 1;
    }
    return 0;
}

// Projective G1 point slots j..j+2 from bnj_bb[o..o+64); 0 when invalid:
// a coordinate >= p, or not (0, 0) (infinity, (0 : 1 : 0)) and not on
// y^2 = x^3 + 3.
fn bnj_g1(o: u64, j: u64) -> u64 {
    if bnj_from_be(j, bufaddr(bnj_bb) + o) == 0 || bnj_from_be(j + 1, bufaddr(bnj_bb) + o + 32) == 0 {
        return 0;
    }
    if bnj_is0(j, 2) == 1 {
        bnj_cp(j + 1, BJS_ONE, 1);
        bnj_cp(j + 2, BJS_ZERO, 1);
        return 1;
    }
    bnj_cp(j + 2, BJS_ONE, 1);
    let t = BJS_T + 8;
    bnj_mul(t, j + 1, j + 1);
    bnj_mul(t + 1, j, j);
    bnj_mul(t + 1, t + 1, j);
    bnj_add(t + 1, t + 1, BJS_B1);
    return bnj_eqn(t, t + 1, 1);
}

// The 64-byte encoding of projective G1 point j at out (zeros for
// infinity).
fn bnj_out_g1(j: u64, out: u64) -> u64 {
    if bnj_is0(j + 2, 1) == 1 {
        let i = 0;
        while i < 64 fuel 64 {
            store8(out + i, 0);
            i = i + 1;
        }
        return 64;
    }
    let t = BJS_T + 12;
    bnj_inv(t, j + 2);
    bnj_mul(t + 1, j, t);
    bnj_mul(t + 2, j + 1, t);
    bnj_to_be(out, t + 1);
    bnj_to_be(out + 32, t + 2);
    return 64;
}

@span(inp, n, out, 64)
fn bnj_add_precompile(inp: u64, n: u64, out: u64) -> u64 {
    bnj_load(inp, n, 0, 128);
    let a = BJS_PA;
    let b = BJS_PA + 3;
    if bnj_g1(0, a) == 0 || bnj_g1(64, b) == 0 {
        return 0;
    }
    rt_call2(bnj_f_g1add, a, a | (b << 16));
    return bnj_out_g1(a, out);
}

@span(inp, n, out, 64)
fn bnj_mul_precompile(inp: u64, n: u64, out: u64) -> u64 {
    bnj_load(inp, n, 0, 96);
    let a = BJS_PA;
    let acc = BJS_PA + 3;
    if bnj_g1(0, a) == 0 {
        return 0;
    }
    // double-and-add from the scalar's top set bit (infinity before it)
    bnj_cp(acc, BJS_ZERO, 1);
    bnj_cp(acc + 1, BJS_ONE, 1);
    bnj_cp(acc + 2, BJS_ZERO, 1);
    let started = 0;
    let i = 0;
    while i < 32 fuel 32 {
        let byte = load8(bufaddr(bnj_bb) + 64 + i);
        let k = 0;
        while k < 8 fuel 8 {
            if started == 1 {
                rt_call2(bnj_f_g1dbl, acc, acc);
            }
            if ((byte >> (7 - k)) & 1) == 1 {
                if started == 0 {
                    bnj_cp(acc, a, 3);
                    started = 1;
                } else {
                    rt_call2(bnj_f_g1add, acc, acc | (a << 16));
                }
            }
            k = k + 1;
        }
        i = i + 1;
    }
    return bnj_out_g1(acc, out);
}

// 1 when the twist point Q (projective, slots q .. q+5, not infinity) is in
// G2: [u+1]Q + psi([u]Q) + psi^2([u]Q) - psi^3([2u]Q) is infinity.
// Uses BJS_PA+12 .. +35.
fn bnj_g2_member(q: u64) -> u64 {
    let a = BJS_PA + 12;
    let b = BJS_PA + 18;
    let c = BJS_PA + 24;
    let s = BJS_PA + 30;
    bnj_cp(a, q, 6);
    let i = 1;
    while i < 63 fuel 63 {
        rt_call2(bnj_f_g2dbl, a, a);
        if ((BNJ_U >> (62 - i)) & 1) == 1 {
            rt_call2(bnj_f_g2add, a, a | (q << 16));
        }
        i = i + 1;
    }
    rt_call2(bnj_f_psi, b, a);
    rt_call2(bnj_f_psi, c, b);
    rt_call2(bnj_f_g2add, s, a | (q << 16));
    rt_call2(bnj_f_g2add, s, s | (b << 16));
    rt_call2(bnj_f_g2add, s, s | (c << 16));
    rt_call2(bnj_f_psi, c, c);
    rt_call2(bnj_f_g2dbl, c, c);
    bnj_f2sub(c + 2, BJS_ZERO2, c + 2);
    rt_call2(bnj_f_g2add, s, s | (c << 16));
    return bnj_is0(s + 4, 2);
}

// One Miller loop over the first m states, then BJS_ACC *= its value.
@pre(m <= BNJ_NB)
fn bnj_miller(m: u64) -> u64 {
    let f = BJS_F;
    bnj_cp(f, BJS_ONE, 1);
    let i = 1;
    while i < 12 fuel 11 {
        bnj_cp(f + i, BJS_ZERO, 1);
        i = i + 1;
    }
    i = 0;
    while i < 64 fuel 64 {
        rt_call2(bnj_f_f12sqr, f, f);
        let k = 0;
        while k < m fuel 16 {
            rt_call2(bnj_f_mldbl, f, BJS_ST + BNJ_SS * k);
            k = k + 1;
        }
        if ((BNJ_LOOP_LO >> (63 - i)) & 1) == 1 {
            k = 0;
            while k < m fuel 16 {
                let s = BJS_ST + BNJ_SS * k;
                rt_call2(bnj_f_mladd, f, s | ((s + 8) << 16));
                k = k + 1;
            }
        }
        i = i + 1;
    }
    let k = 0;
    while k < m fuel 16 {
        let s = BJS_ST + BNJ_SS * k;
        // Q1 = pi(Q) = (conj(x) g1, conj(y) g2), -Q2 = (conj(x1) g1,
        // -conj(y1) g2): psi on the affine points (Z = 1)
        let t = BJS_PA + 36;
        bnj_cp(t, s + 8, 4);
        bnj_cp(t + 4, BJS_ONE2, 2);
        rt_call2(bnj_f_psi, t, t);
        bnj_cp(s + 12, t, 4);
        rt_call2(bnj_f_mladd, f, s | ((s + 12) << 16));
        rt_call2(bnj_f_psi, t, t);
        bnj_f2sub(t + 2, BJS_ZERO2, t + 2);
        bnj_cp(s + 12, t, 4);
        rt_call2(bnj_f_mladd, f, s | ((s + 12) << 16));
        k = k + 1;
    }
    bnj_f12mul(BJS_ACC, BJS_ACC, f);
    return 0;
}

// n <= 192 * 10^6, as crypto/bn254_precompile.tl's bn254_pairing_precompile.
@span(inp, n, out, 32) @pre(n <= 192000000)
fn bnj_pairing_precompile(inp: u64, n: u64, out: u64) -> u64 {
    if n % 192 != 0 {
        return 0;
    }
    let acc = BJS_ACC;
    bnj_cp(acc, BJS_ONE, 1);
    let i = 1;
    while i < 12 fuel 11 {
        bnj_cp(acc + i, BJS_ZERO, 1);
        i = i + 1;
    }
    let p = BJS_PA;
    let q = BJS_PA + 6;
    let a = bufaddr(bnj_bb);
    let m = 0;
    let k = 0;
    let np = n / 192;
    while k < np fuel 1000000 {
        bnj_load(inp, n, k * 192, 192);
        if bnj_g1(0, p) == 0 {
            return 0;
        }
        // Fp2 is encoded (imaginary, real)
        if bnj_from_be(q + 1, a + 64) == 0 || bnj_from_be(q, a + 96) == 0 {
            return 0;
        }
        if bnj_from_be(q + 3, a + 128) == 0 || bnj_from_be(q + 2, a + 160) == 0 {
            return 0;
        }
        let qinf = bnj_is0(q, 4);
        if qinf == 0 {
            // y^2 = x^3 + b', then the subgroup
            let t = BJS_T + 16;
            bnj_f2sqr(t, q + 2);
            bnj_f2sqr(t + 2, q);
            bnj_f2mul(t + 2, t + 2, q);
            bnj_f2add(t + 2, t + 2, BJS_B2);
            if bnj_eqn(t, t + 2, 2) == 0 {
                return 0;
            }
            bnj_cp(q + 4, BJS_ONE2, 2);
            if bnj_g2_member(q) == 0 {
                return 0;
            }
        }
        if qinf == 0 && bnj_is0(p + 2, 1) == 0 {
            let s = BJS_ST + BNJ_SS * m;
            bnj_cp(s, q, 4);
            bnj_cp(s + 4, BJS_ONE2, 2);
            bnj_cp(s + 6, p, 2);
            bnj_cp(s + 8, q, 4);
            m = m + 1;
            if m >= BNJ_NB {
                bnj_miller(m);
                m = 0;
            }
        }
        k = k + 1;
    }
    if m > 0 {
        bnj_miller(m);
    }
    bnj_final_exp(acc);
    i = 0;
    while i < 32 fuel 32 {
        store8(out + i, 0);
        i = i + 1;
    }
    store8(out + 31, bnj_eqn(acc, BJS_ONE, 1) & bnj_is0(acc + 1, 11));
    return 32;
}
@kinds("outside the node: compares its BNJ_ kinds as numbers");
