// P-384 field arithmetic and point routines on generated x86-64 code:
// p384_jit_init() (called once by p384_init, node/pc_p384.tl) writes them
// into one mmap'd area when the CPU has BMI2 and ADX (cpuid leaf 7 ebx bits
// 8 and 19) and sets the entries p384j_*; node/pc_p384.tl then runs them
// through call2 instead of its tl0 bodies (the *_tl functions and the tl0
// point code, which stay the reference and the path without BMI2 / ADX or
// with p384_nojit set). drivers/node_pc_p384.tl's "diff" mode compares every
// kernel with its tl0 body on random and edge operands and runs the
// differential test on both. Public data only (no constant-time claims:
// the inversion and the point routines branch on their data).
//
// Field kernels: bodies called with rbx = &d, rsi = &a, rcx = &b (absolute
// addresses); they clobber every register but rbp and rsp. Their call2
// entries take slot numbers of p384v, call2(f, d, a | (b << 16)), and turn
// them into addresses with p384v's address (fixed when the code is written).
//   mul (mod p or mod n): d = a b / 2^384, CIOS: the running sum t0..t7 in
//     r8..r15, each row one mulx chain over a with b_i in rdx (lows on the
//     adox chain, highs on adcx), then m = t0 n0 and the same chain over the
//     modulus, the shift done by renaming registers. t < 2m between rows
//     (t7 is needed: P-384 fills all 384 bits), one conditional subtraction
//     (cmov) at the end. a, b < m.
//   sqr (mod p): d = a^2 / 2^384: the 15 products a_i a_j (i < j) in rows
//     (adox / adcx), doubled, plus the six squares a_i^2 (one adc chain):
//     the 768-bit square in t0 (stack) and t1..t11 (registers); then six
//     Montgomery rounds over its low half (the mul's reduction chain), its
//     high half added, one conditional subtraction (57 mulx against 72).
//   add, sub (mod p): add / adc (sub / sbb) chains with the carry kept, then
//     a conditional subtraction (add back p masked by the borrow).
// Point routines (call2 entries; rbp = p384v's address inside, the field
// bodies called on fixed slots: the temporaries P384_PT.., P384_ACC):
//   dbl(k, _)        P384_ACC = 2^k P384_ACC (dbl-2001-b, as p384_pt_dbl);
//                    P384_ACC not at infinity, k >= 1
//   madd(s, _)       P384_ACC += the affine point at slots s, s + 1 (maddn:
//                    its negative), add-1998-cmo-2 with Z2 = 1 (8M + 3S)
//   jadd(s, _)       P384_ACC += the Jacobian point at slots s..s + 2 (jaddn:
//                    its negative), 12M + 4S
//                    madd and jadd return 1 and leave P384_ACC untouched when
//                    h = 0 (equal x: p384_pt_add then doubles or goes to
//                    infinity), else 0; P384_ACC not at infinity
//   binvp, binvn(d, a)  slot d = 1 / slot a mod p (mod n), plain integers,
//                    0 < a < m: binary extended Euclid (u = a, v = m,
//                    x1 = 1, x2 = 0 keep x1 a = u and x2 a = v; halve the
//                    even one of u, v (x / 2 = x >> 1, + (m + 1) / 2 when x
//                    is odd), subtract the smaller from the larger, stop at
//                    1), u and v in registers, x1 and x2 in slots
// Layout: p, n, 0, p's n0, n's n0 (read RIP-relative), then code.

@deterministic;

const P384J_PAGE = 32768;
const P384J_CP = 0;
const P384J_CN = 48;
const P384J_CZ = 96;
const P384J_CP0 = 104;
const P384J_CN0 = 112;
const P384J_CODE = 128;
const P384J_RAX = 0;
const P384J_RCX = 1;
const P384J_RDX = 2;
const P384J_RBX = 3;
const P384J_RSP = 4;
const P384J_RBP = 5;
const P384J_RSI = 6;
const P384J_RDI = 7;
const P384J_R8 = 8;
const P384J_R14 = 14;
const P384J_R15 = 15;
const P384J_RIP = 16;
const P384J_ADD = 0x01;
const P384J_ADC = 0x11;
const P384J_SUB = 0x29;
const P384J_SBB = 0x19;
const P384J_XOR = 0x31;
const P384J_AND = 0x21;
const P384J_OR = 0x09;
const P384J_CC_C = 2;
const P384J_CC_Z = 4;
const P384J_CC_NZ = 5;
const P384J_NOB = 0xffffffff;   // no b operand

var p384j_tried: u64;
var p384j_code: u64;
var p384j_base: u64;
var p384j_cpu: [u8; 16];
var p384j_t: [u64; 8];
var p384j_s: [u64; 6];
var p384j_q: [u64; 12];
var p384j_bmul: u64;    // body offsets
var p384j_bsqr: u64;
var p384j_badd: u64;
var p384j_bsub: u64;
var p384j_body: u64;    // the last generated kernel's body offset
var p384j_epi: [u64; 8];
var p384j_nepi: u64;

// One emitted byte, through crypto/x86_jit.tl's emitter (xj_b at xj_pos in
// the page xj_begin mapped).
fn p384j_b(x: u64) -> u64 {
    return xj_b(x);
}

@total fn p384j_d32(x: u64) -> u64 {
    p384j_b(x);
    p384j_b(x >> 8);
    p384j_b(x >> 16);
    return p384j_b(x >> 24);
}

@total fn p384j_q64(x: u64) -> u64 {
    p384j_d32(x);
    return p384j_d32(x >> 32);
}

// REX.W with R = reg bit 3 and B = rm bit 3.
@total fn p384j_rexw(reg: u64, rm: u64) -> u64 {
    return p384j_b(0x48 | (((reg >> 3) & 1) << 2) | ((rm >> 3) & 1));
}

@total fn p384j_modrr(reg: u64, rm: u64) -> u64 {
    return p384j_b(0xc0 | ((reg & 7) << 3) | (rm & 7));
}

// ModRM for [base + disp32] (SIB for rsp / r12), or [rip + disp32] to the
// page offset disp when base is P384J_RIP (nothing may follow the disp32).
@total fn p384j_mem(reg: u64, base: u64, disp: u64) -> u64 {
    if base == P384J_RIP {
        p384j_b(0x05 | ((reg & 7) << 3));
        return p384j_d32(wsub(disp, xj_pos + 4));
    }
    p384j_b(0x80 | ((reg & 7) << 3) | (base & 7));
    if (base & 7) == 4 {
        p384j_b(0x24);
    }
    return p384j_d32(disp);
}

// mov r, [base + disp]
@total fn p384j_ld(r: u64, base: u64, disp: u64) -> u64 {
    p384j_rexw(r, base);
    p384j_b(0x8b);
    return p384j_mem(r, base, disp);
}

// mov [base + disp], r
@total fn p384j_st(base: u64, disp: u64, r: u64) -> u64 {
    p384j_rexw(r, base);
    p384j_b(0x89);
    return p384j_mem(r, base, disp);
}

// dst op= src (op P384J_ADD ..., or 0x89 mov)
@total fn p384j_alu(op: u64, dst: u64, src: u64) -> u64 {
    p384j_rexw(src, dst);
    p384j_b(op);
    return p384j_modrr(src, dst);
}

@total fn p384j_mov(dst: u64, src: u64) -> u64 {
    return p384j_alu(0x89, dst, src);
}

// dst op= [base + disp]
fn p384j_alum(op: u64, dst: u64, base: u64, disp: u64) -> u64 {
    p384j_rexw(dst, base);
    p384j_b(op + 2);
    return p384j_mem(dst, base, disp);
}

// mulx hi, lo, [base + disp]: hi:lo = rdx [base + disp], flags kept.
@total fn p384j_mulx(hi: u64, lo: u64, base: u64, disp: u64) -> u64 {
    p384j_b(0xc4);
    p384j_b(((((hi >> 3) & 1) ^ 1) << 7) | 0x40 | ((((base >> 3) & 1) ^ 1) << 5) | 0x02);
    p384j_b(0x80 | (((lo & 15) ^ 15) << 3) | 0x03);
    p384j_b(0xf6);
    return p384j_mem(hi, base, disp);
}

// adcx (pfx 0x66) / adox (pfx 0xf3) dst, src
@total fn p384j_adx(pfx: u64, dst: u64, src: u64) -> u64 {
    p384j_b(pfx);
    p384j_rexw(dst, src);
    p384j_b(0x0f);
    p384j_b(0x38);
    p384j_b(0xf6);
    return p384j_modrr(dst, src);
}

// adcx / adox dst, [base + disp]
@total fn p384j_adxm(pfx: u64, dst: u64, base: u64, disp: u64) -> u64 {
    p384j_b(pfx);
    p384j_rexw(dst, base);
    p384j_b(0x0f);
    p384j_b(0x38);
    p384j_b(0xf6);
    return p384j_mem(dst, base, disp);
}

// cmovcc dst, src (cc 2: carry, 3: no carry)
@total fn p384j_cmov(cc: u64, dst: u64, src: u64) -> u64 {
    p384j_rexw(dst, src);
    p384j_b(0x0f);
    p384j_b(0x40 | cc);
    return p384j_modrr(dst, src);
}

// imul dst, [base + disp]
@total fn p384j_imulm(dst: u64, base: u64, disp: u64) -> u64 {
    p384j_rexw(dst, base);
    p384j_b(0x0f);
    p384j_b(0xaf);
    return p384j_mem(dst, base, disp);
}

// imul dst, src, imm32
@total fn p384j_imuli(dst: u64, src: u64, imm: u64) -> u64 {
    p384j_rexw(dst, src);
    p384j_b(0x69);
    p384j_modrr(dst, src);
    return p384j_d32(imm);
}

// shr r, n
@total fn p384j_shri(r: u64, n: u64) -> u64 {
    p384j_rexw(0, r);
    p384j_b(0xc1);
    p384j_modrr(5, r);
    return p384j_b(n);
}

// and r, imm32 (sign-extended)
@total fn p384j_andi(r: u64, imm: u64) -> u64 {
    p384j_rexw(0, r);
    p384j_b(0x81);
    p384j_modrr(4, r);
    return p384j_d32(imm);
}

// mov r, imm64
@total fn p384j_movi(r: u64, imm: u64) -> u64 {
    p384j_rexw(0, r);
    p384j_b(0xb8 | (r & 7));
    return p384j_q64(imm);
}


// push r / pop r.
@total fn p384j_push(r: u64) -> u64 {
    if r >= 8 {
        p384j_b(0x41);
    }
    return p384j_b(0x50 | (r & 7));
}

@total fn p384j_pop(r: u64) -> u64 {
    if r >= 8 {
        p384j_b(0x41);
    }
    return p384j_b(0x58 | (r & 7));
}

// lea r, [base + disp]
@total fn p384j_lea(r: u64, base: u64, disp: u64) -> u64 {
    p384j_rexw(r, base);
    p384j_b(0x8d);
    return p384j_mem(r, base, disp);
}

// op [base + disp], r (store direction: P384J_ADD, ADC, SUB, SBB)
@total fn p384j_mop(op: u64, base: u64, disp: u64, r: u64) -> u64 {
    p384j_rexw(r, base);
    p384j_b(op);
    return p384j_mem(r, base, disp);
}

// add / sub r, imm32 (ext 0 add, 5 sub, 6 xor)
@total fn p384j_alui(ext: u64, r: u64, imm: u64) -> u64 {
    p384j_rexw(0, r);
    p384j_b(0x81);
    p384j_modrr(ext, r);
    return p384j_d32(imm);
}

// test r, imm32
@total fn p384j_testi(r: u64, imm: u64) -> u64 {
    p384j_rexw(0, r);
    p384j_b(0xf7);
    p384j_modrr(0, r);
    return p384j_d32(imm);
}

// test qword [base + disp], imm32
@total fn p384j_testm(base: u64, disp: u64, imm: u64) -> u64 {
    p384j_rexw(0, base);
    p384j_b(0xf7);
    p384j_mem(0, base, disp);
    return p384j_d32(imm);
}

// shrd dst, src, 1
@total fn p384j_shrd1(dst: u64, src: u64) -> u64 {
    p384j_rexw(src, dst);
    p384j_b(0x0f);
    p384j_b(0xac);
    p384j_modrr(src, dst);
    return p384j_b(1);
}

// shrd qword [base + disp], src, 1
@total fn p384j_shrd1m(base: u64, disp: u64, src: u64) -> u64 {
    p384j_rexw(src, base);
    p384j_b(0x0f);
    p384j_b(0xac);
    p384j_mem(src, base, disp);
    return p384j_b(1);
}

// shr qword [base + disp], 1
@total fn p384j_shr1m(base: u64, disp: u64) -> u64 {
    p384j_rexw(0, base);
    p384j_b(0xd1);
    return p384j_mem(5, base, disp);
}

// dec qword [base + disp]
@total fn p384j_decm(base: u64, disp: u64) -> u64 {
    p384j_rexw(0, base);
    p384j_b(0xff);
    return p384j_mem(1, base, disp);
}

// call / jmp / jcc rel32 to a page offset.
@total fn p384j_call(target: u64) -> u64 {
    p384j_b(0xe8);
    return p384j_d32(wsub(target, xj_pos + 4));
}

@total fn p384j_jmp(target: u64) -> u64 {
    p384j_b(0xe9);
    return p384j_d32(wsub(target, xj_pos + 4));
}

@total fn p384j_jcc(cc: u64, target: u64) -> u64 {
    p384j_b(0x0f);
    p384j_b(0x80 | cc);
    return p384j_d32(wsub(target, xj_pos + 4));
}

// Forward jmp / jcc rel32: returns the rel32's offset for p384j_patch.
@total fn p384j_jmp_fwd() -> u64 {
    p384j_b(0xe9);
    let at = xj_pos;
    p384j_d32(0);
    return at;
}

@total fn p384j_jcc_fwd(cc: u64) -> u64 {
    p384j_b(0x0f);
    p384j_b(0x80 | cc);
    let at = xj_pos;
    p384j_d32(0);
    return at;
}

// Points the rel32 at offset at to the current position.
fn p384j_patch(at: u64) -> u64 {
    let pos = xj_pos;
    let rel = wsub(pos, wadd(at, 4));
    xj_pos = at;
    p384j_d32(rel);
    xj_pos = pos;
    return 0;
}

// call2 entry: rbx = &d, rsi = &a, rcx = &b from rdi = d, rsi = a | b << 16
// (slot numbers); the body follows (its offset in p384j_body). Returns the
// entry's address.
@total fn p384j_entry() -> u64 {
    let f = p384j_code + xj_pos;
    p384j_movi(P384J_RAX, p384j_base);
    p384j_imuli(P384J_RBX, P384J_RDI, 48);
    p384j_alu(P384J_ADD, P384J_RBX, P384J_RAX);
    p384j_mov(P384J_RCX, P384J_RSI);
    p384j_shri(P384J_RCX, 16);
    p384j_andi(P384J_RCX, 0xffff);
    p384j_imuli(P384J_RCX, P384J_RCX, 48);
    p384j_alu(P384J_ADD, P384J_RCX, P384J_RAX);
    p384j_andi(P384J_RSI, 0xffff);
    p384j_imuli(P384J_RSI, P384J_RSI, 48);
    p384j_alu(P384J_ADD, P384J_RSI, P384J_RAX);
    p384j_body = xj_pos;
    return f;
}

// t0..t7 += rdx [base + disp .. + 40] (t < 2^512 after): mulx into rdi
// (hi) : rax (lo), lows on adox, highs on adcx (xor clears both flags),
// both carries then folded into t6 / t7.
@total @pre(base <= 16 && disp <= 48) fn p384j_chain(base: u64, disp: u64) -> u64 {
    p384j_alu(P384J_XOR, P384J_RAX, P384J_RAX);
    let j = 0;
    while j < 6 fuel 6 {
        p384j_mulx(P384J_RDI, P384J_RAX, base, disp + 8 * j);
        p384j_adx(0xf3, p384j_t[j], P384J_RAX);
        p384j_adx(0x66, p384j_t[j + 1], P384J_RDI);
        j = j + 1;
    }
    p384j_adxm(0xf3, p384j_t[6], P384J_RIP, P384J_CZ);
    p384j_adxm(0x66, p384j_t[7], P384J_RIP, P384J_CZ);
    return p384j_adxm(0xf3, p384j_t[7], P384J_RIP, P384J_CZ);
}

// One Montgomery round: m = t0 n0, t += m (modulus), then t0..t7 <- t1..t7,
// t0 (t0 is 0).
@total @pre(m <= 48 && n0 <= 112) fn p384j_redc_round(m: u64, n0: u64) -> u64 {
    p384j_mov(P384J_RDX, p384j_t[0]);
    p384j_imulm(P384J_RDX, P384J_RIP, n0);
    p384j_chain(P384J_RIP, m);
    let z = p384j_t[0];
    let k = 0;
    while k < 7 fuel 7 {
        p384j_t[k] = p384j_t[k + 1];
        k = k + 1;
    }
    p384j_t[7] = z;
    return 0;
}

// t0..t5 (t6 the top word) = t - m when that does not borrow, through
// rax rdi rdx rsi rcx and sp (registers free by then); stores t0..t5 at
// [rbx], then returns when ret = 1.
fn p384j_condsub_store(m: u64, sp: u64, ret: u64) -> u64 {
    p384j_s[0] = P384J_RAX;
    p384j_s[1] = P384J_RDI;
    p384j_s[2] = P384J_RDX;
    p384j_s[3] = P384J_RSI;
    p384j_s[4] = P384J_RCX;
    p384j_s[5] = sp;
    let i = 0;
    while i < 6 fuel 6 {
        p384j_mov(p384j_s[i], p384j_t[i]);
        i = i + 1;
    }
    p384j_alum(P384J_SUB, p384j_s[0], P384J_RIP, m);
    i = 1;
    while i < 6 fuel 6 {
        p384j_alum(P384J_SBB, p384j_s[i], P384J_RIP, m + 8 * i);
        i = i + 1;
    }
    p384j_alum(P384J_SBB, p384j_t[6], P384J_RIP, P384J_CZ);
    i = 0;
    while i < 6 fuel 6 {
        p384j_cmov(3, p384j_t[i], p384j_s[i]);
        p384j_st(P384J_RBX, 8 * i, p384j_t[i]);
        i = i + 1;
    }
    if ret == 1 {
        p384j_b(0xc3);
    }
    return 0;
}

// d = a b / 2^384 mod m (m at page offset m, its n0 at n0).
fn p384j_gen_mul(m: u64, n0: u64) -> u64 {
    let f = p384j_entry();
    let i = 0;
    while i < 8 fuel 8 {
        p384j_t[i] = 8 + i;
        p384j_alu(P384J_XOR, 8 + i, 8 + i);
        i = i + 1;
    }
    i = 0;
    while i < 6 fuel 6 {
        p384j_ld(P384J_RDX, P384J_RCX, 8 * i);
        p384j_chain(P384J_RSI, 0);
        p384j_redc_round(m, n0);
        i = i + 1;
    }
    p384j_condsub_store(m, p384j_t[7], 1);
    return f;
}

// d = a^2 / 2^384 mod p (see the header): t0 at [rsp], t1..t11 in r9..r15,
// rbx, rbp, rcx, r8 while the square is built.
@total fn p384j_gen_sqr() -> u64 {
    let f = p384j_entry();
    p384j_q[0] = 99;
    p384j_q[1] = 9;
    p384j_q[2] = 10;
    p384j_q[3] = 11;
    p384j_q[4] = 12;
    p384j_q[5] = 13;
    p384j_q[6] = 14;
    p384j_q[7] = 15;
    p384j_q[8] = P384J_RBX;
    p384j_q[9] = P384J_RBP;
    p384j_q[10] = P384J_RCX;
    p384j_q[11] = P384J_R8;
    p384j_push(P384J_RBX);
    p384j_push(P384J_RBP);
    p384j_alui(5, P384J_RSP, 96);
    let k = 1;
    while k < 11 fuel 10 {
        p384j_alu(P384J_XOR, p384j_q[k], p384j_q[k]);
        k = k + 1;
    }
    // the products a_i a_j, i < j: row i adds them at limbs i + j (low) and
    // i + j + 1 (high); limb i + 6 is still 0 when row i starts
    let i = 0;
    while i < 5 fuel 5 {
        p384j_ld(P384J_RDX, P384J_RSI, 8 * i);
        p384j_alu(P384J_XOR, P384J_RAX, P384J_RAX);
        let j = i + 1;
        while j < 6 fuel 5 {
            p384j_mulx(P384J_RDI, P384J_RAX, P384J_RSI, 8 * j);
            p384j_adx(0xf3, p384j_q[i + j], P384J_RAX);
            p384j_adx(0x66, p384j_q[i + j + 1], P384J_RDI);
            j = j + 1;
        }
        p384j_adxm(0xf3, p384j_q[i + 6], P384J_RIP, P384J_CZ);
        i = i + 1;
    }
    // doubled (t11 = the carry out)
    p384j_alu(P384J_XOR, P384J_R8, P384J_R8);
    p384j_alu(P384J_ADD, p384j_q[1], p384j_q[1]);
    k = 2;
    while k < 11 fuel 9 {
        p384j_alu(P384J_ADC, p384j_q[k], p384j_q[k]);
        k = k + 1;
    }
    p384j_alum(P384J_ADC, P384J_R8, P384J_RIP, P384J_CZ);
    // plus a_i^2 at limbs 2i, 2i + 1 (mov and mulx keep the carry)
    p384j_ld(P384J_RDX, P384J_RSI, 0);
    p384j_mulx(P384J_RDI, P384J_RAX, P384J_RSI, 0);
    p384j_st(P384J_RSP, 0, P384J_RAX);
    p384j_alu(P384J_ADD, p384j_q[1], P384J_RDI);
    i = 1;
    while i < 6 fuel 5 {
        p384j_ld(P384J_RDX, P384J_RSI, 8 * i);
        p384j_mulx(P384J_RDI, P384J_RAX, P384J_RSI, 8 * i);
        p384j_alu(P384J_ADC, p384j_q[2 * i], P384J_RAX);
        p384j_alu(P384J_ADC, p384j_q[2 * i + 1], P384J_RDI);
        i = i + 1;
    }
    // the high half to [rsp + 48..], the low half to r8..r13
    k = 6;
    while k < 12 fuel 6 {
        p384j_st(P384J_RSP, 8 * k, p384j_q[k]);
        k = k + 1;
    }
    p384j_ld(P384J_R8, P384J_RSP, 0);
    p384j_alu(P384J_XOR, P384J_R14, P384J_R14);
    p384j_alu(P384J_XOR, P384J_R15, P384J_R15);
    k = 0;
    while k < 8 fuel 8 {
        p384j_t[k] = 8 + k;
        k = k + 1;
    }
    i = 0;
    while i < 6 fuel 6 {
        p384j_redc_round(P384J_CP, P384J_CP0);
        i = i + 1;
    }
    // + the high half: < 2p, so one conditional subtraction
    p384j_alum(P384J_ADD, p384j_t[0], P384J_RSP, 48);
    k = 1;
    while k < 6 fuel 5 {
        p384j_alum(P384J_ADC, p384j_t[k], P384J_RSP, 48 + 8 * k);
        k = k + 1;
    }
    p384j_alum(P384J_ADC, p384j_t[6], P384J_RIP, P384J_CZ);
    p384j_ld(P384J_RBX, P384J_RSP, 104);
    p384j_condsub_store(P384J_CP, p384j_t[7], 0);
    p384j_alui(0, P384J_RSP, 96);
    p384j_pop(P384J_RBP);
    p384j_pop(P384J_RBX);
    p384j_b(0xc3);
    return f;
}

// d = a + b mod p (sub = 0) or a - b mod p (sub = 1).
@total fn p384j_gen_addsub(sub: u64) -> u64 {
    let f = p384j_entry();
    let i = 0;
    while i < 8 fuel 8 {
        p384j_t[i] = 8 + i;
        i = i + 1;
    }
    p384j_alu(P384J_XOR, P384J_R14, P384J_R14);
    i = 0;
    while i < 6 fuel 6 {
        p384j_ld(p384j_t[i], P384J_RSI, 8 * i);
        i = i + 1;
    }
    let op = P384J_ADD;
    let opc = P384J_ADC;
    if sub == 1 {
        op = P384J_SUB;
        opc = P384J_SBB;
    }
    p384j_alum(op, p384j_t[0], P384J_RCX, 0);
    i = 1;
    while i < 6 fuel 5 {
        p384j_alum(opc, p384j_t[i], P384J_RCX, 8 * i);
        i = i + 1;
    }
    if sub == 0 {
        // t6 = r14 = the carry; then subtract p unless that borrows
        p384j_adxm(0x66, P384J_R14, P384J_RIP, P384J_CZ);
        p384j_condsub_store(P384J_CP, P384J_R15, 1);
        return f;
    }
    // rax = 0 - borrow; t += p & rax
    p384j_alu(P384J_SBB, P384J_RAX, P384J_RAX);
    p384j_s[0] = P384J_RDI;
    p384j_s[1] = P384J_RDX;
    p384j_s[2] = P384J_R14;
    p384j_s[3] = P384J_R15;
    p384j_s[4] = P384J_RSI;
    p384j_s[5] = P384J_RCX;
    i = 0;
    while i < 6 fuel 6 {
        p384j_ld(p384j_s[i], P384J_RIP, P384J_CP + 8 * i);
        p384j_alu(P384J_AND, p384j_s[i], P384J_RAX);
        i = i + 1;
    }
    p384j_alu(P384J_ADD, p384j_t[0], p384j_s[0]);
    i = 1;
    while i < 6 fuel 5 {
        p384j_alu(P384J_ADC, p384j_t[i], p384j_s[i]);
        i = i + 1;
    }
    i = 0;
    while i < 6 fuel 6 {
        p384j_st(P384J_RBX, 8 * i, p384j_t[i]);
        i = i + 1;
    }
    p384j_b(0xc3);
    return f;
}

// ---- point routines (rbp = p384v's address) ----

fn p384j_ds(s: u64) -> u64 {
    return 48 * s;
}

// rbx = &d, rsi = &a, rcx = &b (unless P384J_NOB), then call the body.
fn p384j_op(body: u64, d: u64, a: u64, b: u64) -> u64 {
    p384j_lea(P384J_RBX, P384J_RBP, p384j_ds(d));
    p384j_lea(P384J_RSI, P384J_RBP, p384j_ds(a));
    if b != P384J_NOB {
        p384j_lea(P384J_RCX, P384J_RBP, p384j_ds(b));
    }
    return p384j_call(body);
}

fn p384j_fmul(d: u64, a: u64, b: u64) -> u64 {
    return p384j_op(p384j_bmul, d, a, b);
}

fn p384j_fsqr(d: u64, a: u64) -> u64 {
    return p384j_op(p384j_bsqr, d, a, P384J_NOB);
}

fn p384j_fadd(d: u64, a: u64, b: u64) -> u64 {
    return p384j_op(p384j_badd, d, a, b);
}

fn p384j_fsub(d: u64, a: u64, b: u64) -> u64 {
    return p384j_op(p384j_bsub, d, a, b);
}

// slot d = [base + disp .. + 40], through rax.
fn p384j_copyin(d: u64, base: u64, disp: u64) -> u64 {
    let k = 0;
    while k < 6 fuel 6 {
        p384j_ld(P384J_RAX, base, disp + 8 * k);
        p384j_st(P384J_RBP, p384j_ds(d) + 8 * k, P384J_RAX);
        k = k + 1;
    }
    return 0;
}

fn p384j_copy(d: u64, a: u64) -> u64 {
    return p384j_copyin(d, P384J_RBP, p384j_ds(a));
}

// push rbp; rbp = p384v's address. Returns the entry's address.
@total fn p384j_prologue() -> u64 {
    let f = p384j_code + xj_pos;
    p384j_push(P384J_RBP);
    p384j_movi(P384J_RBP, p384j_base);
    p384j_nepi = 0;
    return f;
}

// rdi = p384v's address + 48 rdi (the slot argument's address).
@total fn p384j_argaddr() -> u64 {
    p384j_imuli(P384J_RDI, P384J_RDI, 48);
    return p384j_alu(P384J_ADD, P384J_RDI, P384J_RBP);
}

// Returns 1 from the routine when slot h is zero.
fn p384j_bail(h: u64) -> u64 {
    p384j_ld(P384J_RAX, P384J_RBP, p384j_ds(h));
    let k = 1;
    while k < 6 fuel 5 {
        p384j_alum(P384J_OR, P384J_RAX, P384J_RBP, p384j_ds(h) + 8 * k);
        k = k + 1;
    }
    let skip = p384j_jcc_fwd(P384J_CC_NZ);
    p384j_movi(P384J_RAX, 1);
    let e = p384j_nepi;
    if e >= 8 {
        rt_fatal(91);
    }
    p384j_epi[e] = p384j_jmp_fwd();
    p384j_nepi = e + 1;
    return p384j_patch(skip);
}

// rax = 0 (the bails land after it with rax = 1); pop rbp; ret.
fn p384j_epilogue() -> u64 {
    p384j_alu(P384J_XOR, P384J_RAX, P384J_RAX);
    let i = 0;
    while i < p384j_nepi && i < 8 fuel 8 {
        p384j_patch(p384j_epi[i]);
        i = i + 1;
    }
    p384j_nepi = 0;
    p384j_pop(P384J_RBP);
    return p384j_b(0xc3);
}

// dbl(k, _): P384_ACC = 2^k P384_ACC, dbl-2001-b (a = -3) k times.
fn p384j_gen_dbl() -> u64 {
    let f = p384j_prologue();
    let cnt = p384j_ds(P384_JW);
    p384j_st(P384J_RBP, cnt, P384J_RDI);
    let p = P384_ACC;
    let delta = P384_PT;
    let gamma = P384_PT + 1;
    let beta = P384_PT + 2;
    let alpha = P384_PT + 3;
    let t = P384_PT + 4;
    let u = P384_PT + 5;
    let top = xj_pos;
    p384j_fsqr(delta, p + 2);
    p384j_fsqr(gamma, p + 1);
    p384j_fmul(beta, p, gamma);
    p384j_fsub(t, p, delta);
    p384j_fadd(u, p, delta);
    p384j_fmul(t, t, u);
    p384j_fadd(alpha, t, t);
    p384j_fadd(alpha, alpha, t);
    p384j_fadd(t, p + 1, p + 2);
    p384j_fsqr(t, t);
    p384j_fsub(t, t, gamma);
    p384j_fsub(p + 2, t, delta);
    p384j_fadd(beta, beta, beta);
    p384j_fadd(beta, beta, beta);
    p384j_fsqr(t, alpha);
    p384j_fsub(t, t, beta);
    p384j_fsub(p, t, beta);
    p384j_fsub(u, beta, p);
    p384j_fmul(u, u, alpha);
    p384j_fsqr(gamma, gamma);
    p384j_fadd(gamma, gamma, gamma);
    p384j_fadd(gamma, gamma, gamma);
    p384j_fadd(gamma, gamma, gamma);
    p384j_fsub(p + 1, u, gamma);
    p384j_decm(P384J_RBP, cnt);
    p384j_jcc(P384J_CC_NZ, top);
    p384j_epilogue();
    return f;
}

// The point argument (slot rdi) into x2, y2 (its negative when neg = 1)
// and, when z2 is not P384J_NOB, z2.
fn p384j_argpoint(x2: u64, y2: u64, z2: u64, neg: u64) -> u64 {
    p384j_argaddr();
    p384j_copyin(x2, P384J_RDI, 0);
    if z2 != P384J_NOB {
        p384j_copyin(z2, P384J_RDI, 96);
    }
    if neg == 1 {
        p384j_lea(P384J_RBX, P384J_RBP, p384j_ds(y2));
        p384j_lea(P384J_RSI, P384J_RBP, p384j_ds(P384_ZERO));
        p384j_lea(P384J_RCX, P384J_RDI, 48);
        p384j_call(p384j_bsub);
    } else {
        p384j_copyin(y2, P384J_RDI, 48);
    }
    return 0;
}

// madd / maddn (jac = 0) and jadd / jaddn (jac = 1): P384_ACC += the point
// argument, add-1998-cmo-2 as p384_pt_add.
fn p384j_gen_add(jac: u64, neg: u64) -> u64 {
    let f = p384j_prologue();
    let x1 = P384_ACC;
    let y1 = P384_ACC + 1;
    let z1 = P384_ACC + 2;
    let z1z1 = P384_PT;
    let z2z2 = P384_PT + 1;
    let u1 = P384_PT + 2;
    let u2 = P384_PT + 3;
    let s1 = P384_PT + 4;
    let s2 = P384_PT + 5;
    let h = P384_PT + 6;
    let r = P384_PT + 7;
    let h2 = P384_PT + 8;
    let h3 = P384_PT + 9;
    let v = P384_PT + 10;
    let x3 = P384_PT + 11;
    let w = P384_PT + 12;
    let x2 = P384_PT + 13;
    let y2 = P384_PT + 14;
    let z2 = P384_PT + 15;
    if jac == 0 {
        z2 = P384J_NOB;
        u1 = x1;
        s1 = y1;
    }
    p384j_argpoint(x2, y2, z2, neg);
    p384j_fsqr(z1z1, z1);
    if jac == 1 {
        p384j_fsqr(z2z2, z2);
        p384j_fmul(u1, x1, z2z2);
        p384j_fmul(s1, y1, z2);
        p384j_fmul(s1, s1, z2z2);
    }
    p384j_fmul(u2, x2, z1z1);
    p384j_fmul(s2, y2, z1);
    p384j_fmul(s2, s2, z1z1);
    p384j_fsub(h, u2, u1);
    p384j_fsub(r, s2, s1);
    p384j_bail(h);
    p384j_fsqr(h2, h);
    p384j_fmul(h3, h, h2);
    p384j_fmul(v, u1, h2);
    p384j_fsqr(x3, r);
    p384j_fsub(x3, x3, h3);
    p384j_fsub(x3, x3, v);
    p384j_fsub(x3, x3, v);
    if jac == 1 {
        p384j_fmul(w, z1, z2);
        p384j_fmul(z1, w, h);
    } else {
        p384j_fmul(z1, z1, h);
    }
    p384j_fsub(w, v, x3);
    p384j_fmul(w, w, r);
    p384j_fmul(h3, s1, h3);
    p384j_fsub(y1, w, h3);
    p384j_copy(x1, x3);
    p384j_epilogue();
    return f;
}

// ---- binary inversion (public data, variable time) ----

// u = r8..r13, v = r14 r15 rax rcx rdx rsi (limb k at p384j_q[k], v at
// p384j_q[6 + k]); rbx = p384v's address, rdi scratch.

// Registers r..r + 5 of p384j_q (from index qi) shifted right by one.
@total @pre(qi <= 6) fn p384j_shr6(qi: u64) -> u64 {
    let k = 0;
    while k < 5 fuel 5 {
        p384j_shrd1(p384j_q[qi + k], p384j_q[qi + k + 1]);
        k = k + 1;
    }
    return p384j_shri(p384j_q[qi + 5], 1);
}

// ZF set when the six registers from qi hold 1.
fn p384j_isone6(qi: u64) -> u64 {
    p384j_mov(P384J_RDI, p384j_q[qi]);
    p384j_alui(6, P384J_RDI, 1);
    let k = 1;
    while k < 6 fuel 6 {
        p384j_alu(P384J_OR, P384J_RDI, p384j_q[qi + k]);
        k = k + 1;
    }
    return 0;
}

// slot x = x / 2 mod m: x >> 1, + (m + 1) / 2 (slot mh) when x was odd.
fn p384j_halve(x: u64, mh: u64) -> u64 {
    let dx = p384j_ds(x);
    p384j_testm(P384J_RBX, dx, 1);
    let even = p384j_jcc_fwd(P384J_CC_Z);
    let pass = 0;
    let done = 0;
    while pass < 2 fuel 2 {
        let k = 0;
        while k < 5 fuel 5 {
            p384j_ld(P384J_RDI, P384J_RBX, dx + 8 * k + 8);
            p384j_shrd1m(P384J_RBX, dx + 8 * k, P384J_RDI);
            k = k + 1;
        }
        p384j_shr1m(P384J_RBX, dx + 40);
        if pass == 0 {
            k = 0;
            while k < 6 fuel 6 {
                p384j_ld(P384J_RDI, P384J_RBX, p384j_ds(mh) + 8 * k);
                if k == 0 {
                    p384j_mop(P384J_ADD, P384J_RBX, dx, P384J_RDI);
                } else {
                    p384j_mop(P384J_ADC, P384J_RBX, dx + 8 * k, P384J_RDI);
                }
                k = k + 1;
            }
            done = p384j_jmp_fwd();
            p384j_patch(even);
        }
        pass = pass + 1;
    }
    return p384j_patch(done);
}

// slot d = d - b mod m (d, b < m).
fn p384j_msub(d: u64, b: u64, m: u64) -> u64 {
    let k = 0;
    while k < 6 fuel 6 {
        p384j_ld(P384J_RDI, P384J_RBX, p384j_ds(b) + 8 * k);
        if k == 0 {
            p384j_mop(P384J_SUB, P384J_RBX, p384j_ds(d), P384J_RDI);
        } else {
            p384j_mop(P384J_SBB, P384J_RBX, p384j_ds(d) + 8 * k, P384J_RDI);
        }
        k = k + 1;
    }
    let skip = p384j_jcc_fwd(3);
    k = 0;
    while k < 6 fuel 6 {
        p384j_ld(P384J_RDI, P384J_RBX, p384j_ds(m) + 8 * k);
        if k == 0 {
            p384j_mop(P384J_ADD, P384J_RBX, p384j_ds(d), P384J_RDI);
        } else {
            p384j_mop(P384J_ADC, P384J_RBX, p384j_ds(d) + 8 * k, P384J_RDI);
        }
        k = k + 1;
    }
    return p384j_patch(skip);
}

// registers from di op= registers from si (op then opc), six limbs.
fn p384j_rop6(op: u64, opc: u64, di: u64, si: u64) -> u64 {
    p384j_alu(op, p384j_q[di], p384j_q[si]);
    let k = 1;
    while k < 6 fuel 6 {
        p384j_alu(opc, p384j_q[di + k], p384j_q[si + k]);
        k = k + 1;
    }
    return 0;
}

// binv(d, a) mod the modulus at slot m, (m + 1) / 2 at slot mh.
fn p384j_gen_binv(m: u64, mh: u64) -> u64 {
    let f = p384j_code + xj_pos;
    let x1 = P384_PT + 16;
    let x2 = P384_PT + 17;
    p384j_q[0] = 8;
    p384j_q[1] = 9;
    p384j_q[2] = 10;
    p384j_q[3] = 11;
    p384j_q[4] = 12;
    p384j_q[5] = 13;
    p384j_q[6] = 14;
    p384j_q[7] = 15;
    p384j_q[8] = P384J_RAX;
    p384j_q[9] = P384J_RCX;
    p384j_q[10] = P384J_RDX;
    p384j_q[11] = P384J_RSI;
    p384j_movi(P384J_RBX, p384j_base);
    p384j_imuli(P384J_RDI, P384J_RDI, 48);
    p384j_alu(P384J_ADD, P384J_RDI, P384J_RBX);
    p384j_st(P384J_RBX, p384j_ds(P384_JW), P384J_RDI);
    p384j_imuli(P384J_RSI, P384J_RSI, 48);
    p384j_alu(P384J_ADD, P384J_RSI, P384J_RBX);
    let k = 0;
    while k < 6 fuel 6 {
        p384j_ld(p384j_q[k], P384J_RSI, 8 * k);
        k = k + 1;
    }
    k = 0;
    while k < 6 fuel 6 {
        p384j_ld(p384j_q[6 + k], P384J_RBX, p384j_ds(m) + 8 * k);
        k = k + 1;
    }
    p384j_movi(P384J_RDI, 1);
    p384j_st(P384J_RBX, p384j_ds(x1), P384J_RDI);
    p384j_alu(P384J_XOR, P384J_RDI, P384J_RDI);
    k = 0;
    while k < 6 fuel 6 {
        if k > 0 {
            p384j_st(P384J_RBX, p384j_ds(x1) + 8 * k, P384J_RDI);
        }
        p384j_st(P384J_RBX, p384j_ds(x2) + 8 * k, P384J_RDI);
        k = k + 1;
    }
    let top = xj_pos;
    // while u is even: u /= 2, x1 /= 2
    p384j_testi(p384j_q[0], 1);
    let uodd = p384j_jcc_fwd(P384J_CC_NZ);
    p384j_shr6(0);
    p384j_halve(x1, mh);
    p384j_jmp(top);
    p384j_patch(uodd);
    p384j_isone6(0);
    let done1 = p384j_jcc_fwd(P384J_CC_Z);
    let lv = xj_pos;
    p384j_testi(p384j_q[6], 1);
    let vodd = p384j_jcc_fwd(P384J_CC_NZ);
    p384j_shr6(6);
    p384j_halve(x2, mh);
    p384j_jmp(lv);
    p384j_patch(vodd);
    p384j_isone6(6);
    let done2 = p384j_jcc_fwd(P384J_CC_Z);
    // u >= v: u -= v, x1 -= x2; else v -= u, x2 -= x1
    p384j_rop6(P384J_SUB, P384J_SBB, 0, 6);
    let vbig = p384j_jcc_fwd(P384J_CC_C);
    p384j_msub(x1, x2, m);
    p384j_jmp(top);
    p384j_patch(vbig);
    p384j_rop6(P384J_ADD, P384J_ADC, 0, 6);
    p384j_rop6(P384J_SUB, P384J_SBB, 6, 0);
    p384j_msub(x2, x1, m);
    p384j_jmp(top);
    p384j_patch(done1);
    p384j_ld(P384J_RDI, P384J_RBX, p384j_ds(P384_JW));
    p384j_copyout(P384J_RDI, x1);
    let end = p384j_jmp_fwd();
    p384j_patch(done2);
    p384j_ld(P384J_RDI, P384J_RBX, p384j_ds(P384_JW));
    p384j_copyout(P384J_RDI, x2);
    p384j_patch(end);
    p384j_b(0xc3);
    return f;
}

// [dst ..] = slot a (rbx = p384v's address), through rax.
fn p384j_copyout(dst: u64, a: u64) -> u64 {
    let k = 0;
    while k < 6 fuel 6 {
        p384j_ld(P384J_RAX, P384J_RBX, p384j_ds(a) + 8 * k);
        p384j_st(dst, 8 * k, P384J_RAX);
        k = k + 1;
    }
    return 0;
}


// p384v's address is p384v_at + 8 when the compiler laid them out in
// declaration order: p384j_layout marks both ends of p384v and reads them
// back through that address.
@trusted("raw loads of p384v's first and last words at base = bufaddr(p384v_at) + 8, the address the layout puts p384v at") fn p384j_rd(base: u64, last: u64) -> u64 {
    return load64(base) == 0x5a5a1234 && load64(base + last * 8) == 0xa5a54321;
}

fn p384j_layout(base: u64) -> u64 {
    let last = P384_NSLOT * 6 - 1;
    let k0 = p384v[0];
    let k1 = p384v[last];
    p384v[0] = 0x5a5a1234;
    p384v[last] = 0xa5a54321;
    let ok = p384j_rd(base, last);
    p384v[0] = k0;
    p384v[last] = k1;
    return ok;
}

// cpuid leaf 7's ebx (0 when the CPU has no leaf 7), through x86_jit.tl's
// probe f(leaf, out), which stores eax ebx ecx edx at out.
fn p384j_cpuid7_ebx() -> u64 {
    // wasm has no cpuid (and no JIT): no features, the portable path
    if TL_WASM != 0 {
        return 0;
    }
    let p = bufaddr(p384j_cpu);
    let f = xjn_probe_build();
    rt_call2(f, 0, p);
    let r = 0;
    if p384j_cpu[0] >= 7 || p384j_cpu[1] != 0 {
        rt_call2(f, 7, p);
        r = p384j_cpu[4] | (p384j_cpu[5] << 8) | (p384j_cpu[6] << 16) | (p384j_cpu[7] << 24);
    }
    return r;
}

// Writes the code once (see the header); returns 1 when it is on.
@once fn p384_jit_init() -> u64 {
    if p384j_tried != 0 {
        return p384j_mul != 0;
    }
    p384j_tried = 1;
    if p384_nojit != 0 {
        return 0;
    }
    // p384v's address: p384v_at + 8 when the compiler laid them out in
    // declaration order; check both ends of p384v through it, else stay off.
    p384j_base = bufaddr(p384v_at) + 8;
    if p384j_layout(p384j_base) == 0 {
        return 0;
    }
    let b7 = p384j_cpuid7_ebx();
    if ((b7 >> 8) & 1) == 0 || ((b7 >> 19) & 1) == 0 {
        return 0;
    }
    // the code page: x86_jit.tl's xj_begin maps it (xj_pos 0), xj_end makes it read+exec
    p384j_code = xj_begin();
    p384j_q64(P384_P0);
    p384j_q64(P384_P1);
    p384j_q64(P384_P2);
    p384j_q64(P384_P3);
    p384j_q64(P384_P4);
    p384j_q64(P384_P5);
    p384j_q64(P384_N0);
    p384j_q64(P384_N1);
    p384j_q64(P384_N2);
    p384j_q64(P384_N3);
    p384j_q64(P384_N4);
    p384j_q64(P384_N5);
    p384j_q64(0);
    p384j_q64(P384_P_N0);
    p384j_q64(P384_N_N0);
    xj_pos = P384J_CODE;
    let fm = p384j_gen_mul(P384J_CP, P384J_CP0);
    p384j_bmul = p384j_body;
    let fnm = p384j_gen_mul(P384J_CN, P384J_CN0);
    let fa = p384j_gen_addsub(0);
    p384j_badd = p384j_body;
    let fs = p384j_gen_addsub(1);
    p384j_bsub = p384j_body;
    let fq = p384j_gen_sqr();
    p384j_bsqr = p384j_body;
    let fd = p384j_gen_dbl();
    let fma = p384j_gen_add(0, 0);
    let fman = p384j_gen_add(0, 1);
    let fja = p384j_gen_add(1, 0);
    let fjan = p384j_gen_add(1, 1);
    let fbp = p384j_gen_binv(P384_P, P384_PH);
    let fbn = p384j_gen_binv(P384_N, P384_NH);
    if xj_pos > P384J_PAGE {
        rt_fatal(91);
    }
    xj_end();
    p384j_mul = fm;
    p384j_nmul = fnm;
    p384j_add = fa;
    p384j_sub = fs;
    p384j_sqr = fq;
    p384j_dbl = fd;
    p384j_madd = fma;
    p384j_maddn = fman;
    p384j_jadd = fja;
    p384j_jaddn = fjan;
    p384j_binvp = fbp;
    p384j_binvn = fbn;
    return 1;
}
@kinds("compares P384J_ kinds as numbers: those families are not enums yet");
