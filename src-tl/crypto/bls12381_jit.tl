// BLS12-381 Fp on generated x86-64 code: bj_init() (called by curve_init)
// writes, once, straight-line mulx / adcx / adox (BMI2 + ADX) kernels for
// the slot functions of bls12381_fpmul.tl and bls12381_tower.tl into one
// mmap'd page and sets bj_on; those functions then run the kernel through
// call2 instead of their tl0 bodies, which stay as the ct_*_tl reference
// (drivers/bls_test.tl "jitdiff" checks every kernel against them on random
// and edge inputs). Without BMI2 and ADX (cpuid leaf 7) bj_on stays 0 and
// nothing changes. Like the tl0 bodies the kernels have no branches and no
// secret-dependent addresses: operands are slot numbers (public) and the
// conditional subtractions are cmov.
//
// A kernel takes two arguments (call2): the destination slot and the source
// slots packed 16 bits each (NSLOT < 2^16), and turns slots into addresses
// with the address of fe, fixed when the page is written. Montgomery
// products scan operands with the reduction interleaved (CIOS): the running
// sum t0..t6 in r8..r14, each row one mulx chain on two carry chains (adox
// for the low words, adcx for the high), then one reduction row m = t0 n0,
// t += m p, the shift done by renaming registers.

// Page layout: constants (p, 0, n0) first, read RIP-relative, then code.
const BJ_PAGE = 262144;
const BJ_CP = 0;
const BJ_CZ = 48;
const BJ_CN0 = 56;
// Register numbers; BJ_RIP as a base means [rip + disp32] to a page offset.
const BJ_RAX = 0;
const BJ_RCX = 1;
const BJ_RDX = 2;
const BJ_RBX = 3;
const BJ_RSP = 4;
const BJ_RBP = 5;
const BJ_RSI = 6;
const BJ_RDI = 7;
const BJ_R14 = 14;
const BJ_R15 = 15;
const BJ_RIP = 16;
// ALU opcodes, r/m <- r direction (+2: r <- r/m).
const BJ_ADD = 0x01;
const BJ_ADC = 0x11;
const BJ_SUB = 0x29;
const BJ_SBB = 0x19;
const BJ_XOR = 0x31;
const BJ_AND = 0x21;
// A routine's frame: the argument addresses rdi rsi rbx rcx at rsp + 0,
// 8, 16, 24, then temps from BJ_ST. Operands of the call helpers (bj_addr):
// BJ_PK k + off is the address saved at rsp + 8 k plus off bytes, BJ_TK +
// off the frame temp at rsp + off, BJ_AK + off the absolute address of fe
// plus off. Element sizes in bytes: BJ_E1 (Fp),
// BJ_E2, BJ_E6, BJ_E12.
const BJ_SD = 0;
const BJ_SA = 8;
const BJ_SB = 16;
const BJ_ST = 64;
const BJ_PK = 16777216;
const BJ_TK = 251658240;
const BJ_AK = 234881024;
const BJ_E1 = 48;
const BJ_E2 = 96;
const BJ_E6 = 288;
const BJ_E12 = 576;

// ct-public: jit flag (cpuid), read by the dispatching functions
var bj_on: u64;
var bj_tried: u64;
var bj_code: u64;
@capacity(BJ_PAGE, trusted) var bj_pos: u64;
// Entry points (code addresses), one per dispatching function.
// ct-public: kernel address
var bj_f_mul: u64;
// ct-public: kernel address
var bj_f_sqr: u64;
// ct-public: kernel address
var bj_f_mul2: u64;
// ct-public: kernel address
var bj_f_add: u64;
// ct-public: kernel address
var bj_f_sub: u64;
// ct-public: kernel address
var bj_f_addnr: u64;
// ct-public: kernel address
var bj_f_fp2mul: u64;
// ct-public: kernel address
var bj_f_fp2sqr: u64;
// ct-public: kernel address
var bj_f_fp6mul: u64;
// ct-public: kernel address
var bj_f_fp12mul: u64;
// ct-public: kernel address
var bj_f_fp12sqr: u64;
var bj_f_cycsqr: u64;
var bj_f_mulline: u64;
// ct-public: kernel address
var bj_f_g1add: u64;
// ct-public: kernel address
var bj_f_g1dbl: u64;
// ct-public: kernel address
var bj_f_g2add: u64;
// ct-public: kernel address
var bj_f_g2dbl: u64;
// ct-public: kernel address
var bj_f_inv: u64;
// ct-public: kernel address
var bj_f_sqrt: u64;
var bj_f_pm34: u64;
// Internal routines (code offsets in the page; see bj_rbegin).
var bj_r_mul: u64;
var bj_r_sqr: u64;
var bj_r_mul2: u64;
var bj_r_add: u64;
var bj_r_sub: u64;
var bj_r_addnr: u64;
var bj_r_fp2mul: u64;
var bj_r_fp2sqr: u64;
var bj_r_fp2add: u64;
var bj_r_fp2sub: u64;
var bj_r_fp2xi: u64;
var bj_r_fp6mul: u64;
var bj_r_fp6m01: u64;
var bj_r_fp6m1: u64;
var bj_r_fp6add: u64;
var bj_r_fp6sub: u64;
var bj_r_fp6v: u64;
var bj_r_fp12mul: u64;
var bj_r_fp12sqr: u64;
var bj_r_cpair0: u64;
var bj_r_cpair1: u64;
var bj_r_add2z: u64;
var bj_r_sub2z: u64;
var bj_r_cycsqr: u64;
var bj_r_mulline: u64;
var bj_r_g1add: u64;
var bj_r_g1dbl: u64;
var bj_r_g2add: u64;
var bj_r_g2dbl: u64;
var bj_r_inv: u64;
var bj_r_sqrt: u64;
var bj_r_pm34: u64;
var bj_cpu: [u8; 16];
// The address of fe (bj_init).
@range(0x7fffffffffff) var bj_fe: u64;
// The running sum's registers t0..t6 (renamed by each reduction row) and
// the six registers of a conditional subtraction.
var bj_t: [u64; 8];
var bj_s: [u64; 8];
// 1 while writing the lazy products of the power chains: no final
// subtractions, inputs and outputs below 2p (4p < 2^384, so a b + m p <
// 2p 2^384).
var bj_lazy: u64;
var bj_r_mull: u64;
var bj_r_sqrl: u64;
var bj_r_red: u64;
var bj_r_jdbl: u64;
var bj_r_jmadd: u64;
var bj_r_x2: u64;
var bj_f_x2: u64;
var bj_r_mldbl: u64;
var bj_r_mladd: u64;
var bj_f_mldbl: u64;
var bj_f_mladd: u64;

@trusted("stores one byte at bj_pos in the JIT page bj_code (the BJ_PAGE-byte page bj_init maps); bj_pos is that page's fill counter, @capacity(BJ_PAGE, trusted)")
fn bj_b(x: u64) -> u64 {
    store8(bj_code + bj_pos, x & 255);
    bj_pos = bj_pos + 1;
    return 0;
}

fn bj_d32(x: u64) -> u64 {
    bj_b(x);
    bj_b(x >> 8);
    bj_b(x >> 16);
    return bj_b(x >> 24);
}

fn bj_q64(x: u64) -> u64 {
    bj_d32(x);
    return bj_d32(x >> 32);
}

// REX.W with R = reg bit 3 and B = rm bit 3.
fn bj_rexw(reg: u64, rm: u64) -> u64 {
    return bj_b(0x48 | (((reg >> 3) & 1) << 2) | ((rm >> 3) & 1));
}

fn bj_modrr(reg: u64, rm: u64) -> u64 {
    return bj_b(0xc0 | ((reg & 7) << 3) | (rm & 7));
}

// ModRM for [base + disp32] (SIB for rsp / r12), or [rip + disp32] to the
// page offset disp when base is BJ_RIP (nothing may follow the disp32).
fn bj_mem(reg: u64, base: u64, disp: u64) -> u64 {
    if base == BJ_RIP {
        bj_b(0x05 | ((reg & 7) << 3));
        return bj_d32(wsub(disp, bj_pos + 4));
    }
    bj_b(0x80 | ((reg & 7) << 3) | (base & 7));
    if (base & 7) == 4 {
        bj_b(0x24);
    }
    return bj_d32(disp);
}

// mov r, [base + disp]
fn bj_ld(r: u64, base: u64, disp: u64) -> u64 {
    bj_rexw(r, base);
    bj_b(0x8b);
    return bj_mem(r, base, disp);
}

// mov [base + disp], r
fn bj_st(base: u64, disp: u64, r: u64) -> u64 {
    bj_rexw(r, base);
    bj_b(0x89);
    return bj_mem(r, base, disp);
}

// dst op= src (op BJ_ADD ..., or 0x89 mov)
fn bj_alu(op: u64, dst: u64, src: u64) -> u64 {
    bj_rexw(src, dst);
    bj_b(op);
    return bj_modrr(src, dst);
}

fn bj_mov(dst: u64, src: u64) -> u64 {
    return bj_alu(0x89, dst, src);
}

// dst op= [base + disp]
fn bj_alum(op: u64, dst: u64, base: u64, disp: u64) -> u64 {
    bj_rexw(dst, base);
    bj_b(op + 2);
    return bj_mem(dst, base, disp);
}

// mulx hi, lo, [base + disp]: hi:lo = rdx [base + disp], flags kept.
fn bj_mulx(hi: u64, lo: u64, base: u64, disp: u64) -> u64 {
    bj_b(0xc4);
    bj_b(((((hi >> 3) & 1) ^ 1) << 7) | 0x40 | ((((base >> 3) & 1) ^ 1) << 5) | 0x02);
    bj_b(0x80 | (((lo & 15) ^ 15) << 3) | 0x03);
    bj_b(0xf6);
    return bj_mem(hi, base, disp);
}

// adcx (pfx 0x66) / adox (pfx 0xf3) dst, src
fn bj_adx(pfx: u64, dst: u64, src: u64) -> u64 {
    bj_b(pfx);
    bj_rexw(dst, src);
    bj_b(0x0f);
    bj_b(0x38);
    bj_b(0xf6);
    return bj_modrr(dst, src);
}

// adcx / adox dst, [base + disp]
fn bj_adxm(pfx: u64, dst: u64, base: u64, disp: u64) -> u64 {
    bj_b(pfx);
    bj_rexw(dst, base);
    bj_b(0x0f);
    bj_b(0x38);
    bj_b(0xf6);
    return bj_mem(dst, base, disp);
}

// cmovcc dst, src (cc 2: carry, 3: no carry)
fn bj_cmov(cc: u64, dst: u64, src: u64) -> u64 {
    bj_rexw(dst, src);
    bj_b(0x0f);
    bj_b(0x40 | cc);
    return bj_modrr(dst, src);
}

// imul dst, [base + disp]
fn bj_imulm(dst: u64, base: u64, disp: u64) -> u64 {
    bj_rexw(dst, base);
    bj_b(0x0f);
    bj_b(0xaf);
    return bj_mem(dst, base, disp);
}

// imul dst, src, imm32
fn bj_imuli(dst: u64, src: u64, imm: u64) -> u64 {
    bj_rexw(dst, src);
    bj_b(0x69);
    bj_modrr(dst, src);
    return bj_d32(imm);
}

// shr r, n
fn bj_shri(r: u64, n: u64) -> u64 {
    bj_rexw(0, r);
    bj_b(0xc1);
    bj_modrr(5, r);
    return bj_b(n);
}

// op r, imm32 (sign-extended; ext 0 add, 4 and, 5 sub)
fn bj_immop(ext: u64, r: u64, imm: u64) -> u64 {
    bj_rexw(0, r);
    bj_b(0x81);
    bj_modrr(ext, r);
    return bj_d32(imm);
}

// mov r, imm64
fn bj_movi(r: u64, imm: u64) -> u64 {
    bj_rexw(0, r);
    bj_b(0xb8 | (r & 7));
    return bj_q64(imm);
}

// ---- kernel pieces ----

// t0..t6 = r8..r14 (names only).
@total fn bj_tname() -> u64 {
    let i = 0;
    while i < 7 fuel 7 {
        bj_t[i] = 8 + i;
        i = i + 1;
    }
    return 0;
}

// t0..t6 = 0.
fn bj_tzero() -> u64 {
    bj_tname();
    let i = 0;
    while i < 7 fuel 7 {
        bj_alu(BJ_XOR, bj_t[i], bj_t[i]);
        i = i + 1;
    }
    return 0;
}

// t0..t6 += rdx [base + disp .. + 40]: mulx into rdi (hi) : rax (lo), lows
// on the adox chain, highs on adcx (xor clears both flags). The callers
// keep the sum below 2^448, so neither chain carries out of t6.
fn bj_chain(base: u64, disp: u64) -> u64 {
    bj_alu(BJ_XOR, BJ_RAX, BJ_RAX);
    let j = 0;
    while j < 6 fuel 6 {
        bj_mulx(BJ_RDI, BJ_RAX, base, disp + 8 * j);
        bj_adx(0xf3, bj_t[j], BJ_RAX);
        bj_adx(0x66, bj_t[j + 1], BJ_RDI);
        j = j + 1;
    }
    return bj_adxm(0xf3, bj_t[6], BJ_RIP, BJ_CZ);
}

// One reduction row: m = t0 n0, t += m p (t0 becomes 0), then the renaming
// t0..t6 <- t1..t6, t0.
fn bj_redrow() -> u64 {
    bj_mov(BJ_RDX, bj_t[0]);
    bj_imulm(BJ_RDX, BJ_RIP, BJ_CN0);
    bj_chain(BJ_RIP, BJ_CP);
    let z = bj_t[0];
    let i = 0;
    while i < 6 fuel 6 {
        bj_t[i] = bj_t[i + 1];
        i = i + 1;
    }
    bj_t[6] = z;
    return 0;
}

// t0..t5 = t0..t5 - p when that does not borrow, through rax rdi rsi rbx
// rcx rbp (nothing live there when it runs).
fn bj_condsub() -> u64 {
    bj_s[0] = BJ_RAX;
    bj_s[1] = BJ_RDI;
    bj_s[2] = BJ_RSI;
    bj_s[3] = BJ_RBX;
    bj_s[4] = BJ_RCX;
    bj_s[5] = BJ_RBP;
    let i = 0;
    while i < 6 fuel 6 {
        bj_mov(bj_s[i], bj_t[i]);
        i = i + 1;
    }
    bj_alum(BJ_SUB, bj_s[0], BJ_RIP, BJ_CP);
    i = 1;
    while i < 6 fuel 6 {
        bj_alum(BJ_SBB, bj_s[i], BJ_RIP, BJ_CP + 8 * i);
        i = i + 1;
    }
    i = 0;
    while i < 6 fuel 6 {
        bj_cmov(3, bj_t[i], bj_s[i]);
        i = i + 1;
    }
    return 0;
}

// Store t0..t5 at off bytes past the address saved at [rsp + sp] (mode 0,
// through rdx) or at the frame temp rsp + sp + off (mode 1).
fn bj_tstore(mode: u64, sp: u64, off: u64) -> u64 {
    let base = BJ_RSP;
    let o = sp + off;
    if mode == 0 {
        bj_ld(BJ_RDX, BJ_RSP, sp);
        base = BJ_RDX;
        o = off;
    }
    let i = 0;
    while i < 6 fuel 6 {
        bj_st(base, o + 8 * i, bj_t[i]);
        i = i + 1;
    }
    return 0;
}

// t = (a b [+ c e]) / 2^384 mod p, fully reduced. One product: a, b < 4p
// (t < 3p before the two subtractions); two: every input < 2p (t < 2p).
// Operands are [reg + disp] with reg among rsi rbx rcx rbp (clobbered by
// the subtractions) or rsp. The running sum stays below 2^448: each row
// adds at most 2^447 + 2^445 to t < 2^385 before shifting.
fn bj_mont(np: u64, ar: u64, ad: u64, br: u64, bd: u64, cr: u64, cd: u64, er: u64, ed: u64) -> u64 {
    bj_tzero();
    let i = 0;
    while i < 6 fuel 6 {
        bj_ld(BJ_RDX, br, bd + 8 * i);
        bj_chain(ar, ad);
        if np == 2 {
            bj_ld(BJ_RDX, er, wadd(ed, 8 * i));
            bj_chain(cr, cd);
        }
        bj_redrow();
        i = i + 1;
    }
    if bj_lazy == 0 {
        bj_condsub();
        bj_condsub();
    }
    return 0;
}

// t0..t5 (r8..r13) = the 6 limbs at [base + disp].
fn bj_tload(base: u64, disp: u64) -> u64 {
    bj_tname();
    let i = 0;
    while i < 6 fuel 6 {
        bj_ld(bj_t[i], base, disp + 8 * i);
        i = i + 1;
    }
    return 0;
}

// t op= [base + disp] (op BJ_ADD: add / adc chain, BJ_SUB: sub / sbb).
fn bj_tchain(op: u64, base: u64, disp: u64) -> u64 {
    bj_alum(op, bj_t[0], base, disp);
    let op2 = BJ_ADC;
    if op == BJ_SUB {
        op2 = BJ_SBB;
    }
    let i = 1;
    while i < 6 fuel 6 {
        bj_alum(op2, bj_t[i], base, disp + 8 * i);
        i = i + 1;
    }
    return 0;
}

// t = t - [base + disp] mod p (both reduced): subtract, then add p masked
// by the borrow (rax = 0 - borrow) through rdi rdx r14 r15 rcx rbp.
fn bj_tsubmod(base: u64, disp: u64) -> u64 {
    bj_tchain(BJ_SUB, base, disp);
    bj_alu(BJ_SBB, BJ_RAX, BJ_RAX);
    bj_s[0] = BJ_RDI;
    bj_s[1] = BJ_RDX;
    bj_s[2] = BJ_R14;
    bj_s[3] = BJ_R15;
    bj_s[4] = BJ_RCX;
    bj_s[5] = BJ_RBP;
    let i = 0;
    while i < 6 fuel 6 {
        bj_ld(bj_s[i], BJ_RIP, BJ_CP + 8 * i);
        bj_alu(BJ_AND, bj_s[i], BJ_RAX);
        i = i + 1;
    }
    bj_alu(BJ_ADD, bj_t[0], bj_s[0]);
    i = 1;
    while i < 6 fuel 6 {
        bj_alu(BJ_ADC, bj_t[i], bj_s[i]);
        i = i + 1;
    }
    return 0;
}

// t = t + [base + disp] mod p (both reduced; the sum < 2p < 2^384).
fn bj_taddmod(base: u64, disp: u64) -> u64 {
    bj_tchain(BJ_ADD, base, disp);
    return bj_condsub();
}

// lea r, [base + disp]
fn bj_lea(r: u64, base: u64, disp: u64) -> u64 {
    bj_rexw(r, base);
    bj_b(0x8d);
    return bj_mem(r, base, disp);
}

// call rel32 to the page offset f
fn bj_call(f: u64) -> u64 {
    bj_b(0xe8);
    return bj_d32(wsub(f, bj_pos + 4));
}

// reg = the address operand op names (BJ_PK k + off or BJ_TK + off).
fn bj_addr(reg: u64, op: u64) -> u64 {
    let k = op >> 24;
    let off = op & 16777215;
    if k == 15 {
        return bj_lea(reg, BJ_RSP, off);
    }
    if k == 14 {
        return bj_movi(reg, bj_fe + off);
    }
    bj_ld(reg, BJ_RSP, 8 * k);
    if off != 0 {
        bj_immop(0, reg, off);
    }
    return 0;
}

// Call routine f with rdi rsi rbx (rcx) = the operands d a b (c).
fn bj_c3(f: u64, d: u64, a: u64, b: u64) -> u64 {
    bj_addr(BJ_RDI, d);
    bj_addr(BJ_RSI, a);
    bj_addr(BJ_RBX, b);
    return bj_call(f);
}

fn bj_c4(f: u64, d: u64, a: u64, b: u64, c: u64) -> u64 {
    bj_addr(BJ_RDI, d);
    bj_addr(BJ_RSI, a);
    bj_addr(BJ_RBX, b);
    bj_addr(BJ_RCX, c);
    return bj_call(f);
}

// Copy n words from operand a to operand d.
fn bj_copy(d: u64, a: u64, n: u64) -> u64 {
    bj_addr(BJ_RDI, d);
    bj_addr(BJ_RSI, a);
    let i = 0;
    while i < n fuel 72 {
        bj_ld(BJ_RAX, BJ_RSI, 8 * i);
        bj_st(BJ_RDI, 8 * i, BJ_RAX);
        i = i + 1;
    }
    return 0;
}

// ---- routines ----
// A routine is called inside the page: rdi = the destination address,
// rsi rbx rcx (rbp for mul2) the sources; it clobbers every register but
// rsp and keeps a frame of its own (frame bytes: the four argument
// addresses, then temps from BJ_ST). Returns its page offset. Outputs may
// alias inputs: composites build their result in temps and copy it last.

fn bj_rbegin(frame: u64) -> u64 {
    let f = bj_pos;
    bj_immop(5, BJ_RSP, frame);
    bj_st(BJ_RSP, 0, BJ_RDI);
    bj_st(BJ_RSP, 8, BJ_RSI);
    bj_st(BJ_RSP, 16, BJ_RBX);
    bj_st(BJ_RSP, 24, BJ_RCX);
    return f;
}

fn bj_rend(frame: u64) -> u64 {
    bj_immop(0, BJ_RSP, frame);
    return bj_b(0xc3);
}

// mul (np 1, b = a when sqr) and mul2 (np 2: + c e).
fn bj_gen_rmul(np: u64, sqr: u64) -> u64 {
    let f = bj_rbegin(64);
    if np == 2 {
        bj_mont(2, BJ_RSI, 0, BJ_RBX, 0, BJ_RCX, 0, BJ_RBP, 0);
    } else if sqr == 1 {
        bj_mont(1, BJ_RSI, 0, BJ_RSI, 0, 0, 0, 0, 0);
    } else {
        bj_mont(1, BJ_RSI, 0, BJ_RBX, 0, 0, 0, 0, 0);
    }
    bj_tstore(0, BJ_SD, 0);
    bj_rend(64);
    return f;
}

// Lazy mul / sqr (a, b < 2p, d < 2p, not reduced).
fn bj_gen_rmull(sqr: u64) -> u64 {
    bj_lazy = 1;
    let f = bj_gen_rmul(1, sqr);
    bj_lazy = 0;
    return f;
}

// d = a mod p for a < 2p.
fn bj_gen_rred() -> u64 {
    let f = bj_rbegin(64);
    bj_tload(BJ_RSI, 0);
    bj_condsub();
    bj_tstore(0, BJ_SD, 0);
    bj_rend(64);
    return f;
}

// add (kind 0), sub (1), addnr (2) on n coefficients (Fp: 1, Fp2: 2).
fn bj_gen_raddsub(kind: u64, n: u64) -> u64 {
    let f = bj_rbegin(64);
    let c = 0;
    while c < n fuel 2 {
        bj_ld(BJ_RSI, BJ_RSP, BJ_SA);
        bj_ld(BJ_RBX, BJ_RSP, BJ_SB);
        bj_tload(BJ_RSI, BJ_E1 * c);
        if kind == 0 {
            bj_taddmod(BJ_RBX, BJ_E1 * c);
        } else if kind == 1 {
            bj_tsubmod(BJ_RBX, BJ_E1 * c);
        } else {
            bj_tchain(BJ_ADD, BJ_RBX, BJ_E1 * c);
        }
        bj_tstore(0, BJ_SD, BJ_E1 * c);
        c = c + 1;
    }
    bj_rend(64);
    return f;
}

// Copy the frame temp rsp + sp to off bytes past the destination address.
fn bj_tcopyout(sp: u64, off: u64) -> u64 {
    bj_ld(BJ_RDX, BJ_RSP, BJ_SD);
    let i = 0;
    while i < 6 fuel 6 {
        bj_ld(BJ_RAX, BJ_RSP, sp + 8 * i);
        bj_st(BJ_RDX, off + 8 * i, BJ_RAX);
        i = i + 1;
    }
    return 0;
}

// Fp2 mul as ct_fp2_mul_tl: T = -b1, d1 = a0 b1 + a1 b0, d0 = a0 b0 + a1 T
// (one mul2 each).
fn bj_gen_rfp2mul() -> u64 {
    let f = bj_rbegin(256);
    bj_tname();
    let i = 0;
    while i < 6 fuel 6 {
        bj_alu(BJ_XOR, bj_t[i], bj_t[i]);
        i = i + 1;
    }
    bj_tsubmod(BJ_RBX, BJ_E1);
    bj_tstore(1, BJ_ST, 0);
    bj_ld(BJ_RSI, BJ_RSP, BJ_SA);
    bj_ld(BJ_RBX, BJ_RSP, BJ_SB);
    bj_mont(2, BJ_RSI, 0, BJ_RBX, BJ_E1, BJ_RSI, BJ_E1, BJ_RBX, 0);
    bj_tstore(1, BJ_ST, BJ_E1);
    bj_ld(BJ_RSI, BJ_RSP, BJ_SA);
    bj_ld(BJ_RBX, BJ_RSP, BJ_SB);
    bj_mont(2, BJ_RSI, 0, BJ_RBX, 0, BJ_RSI, BJ_E1, BJ_RSP, BJ_ST);
    bj_tstore(0, BJ_SD, 0);
    bj_tcopyout(BJ_ST + BJ_E1, BJ_E1);
    bj_rend(256);
    return f;
}

// Fp2 sqr as ct_fp2_sqr_tl: s = a0 + a1 (unreduced, < 2p), m = a0 - a1,
// d0 = s m, d1 = 2 a0 a1.
fn bj_gen_rfp2sqr() -> u64 {
    let f = bj_rbegin(320);
    bj_tload(BJ_RSI, 0);
    bj_tchain(BJ_ADD, BJ_RSI, BJ_E1);
    bj_tstore(1, BJ_ST, 0);
    bj_tload(BJ_RSI, 0);
    bj_tsubmod(BJ_RSI, BJ_E1);
    bj_tstore(1, BJ_ST, 48);
    bj_ld(BJ_RSI, BJ_RSP, BJ_SA);
    bj_mont(1, BJ_RSI, 0, BJ_RSI, BJ_E1, 0, 0, 0, 0);
    bj_tstore(1, BJ_ST, 96);
    bj_mont(1, BJ_RSP, BJ_ST, BJ_RSP, BJ_ST + 48, 0, 0, 0, 0);
    bj_tstore(1, BJ_ST, 144);
    bj_tload(BJ_RSP, BJ_ST + 96);
    bj_taddmod(BJ_RSP, BJ_ST + 96);
    bj_tstore(1, BJ_ST, 96);
    bj_tcopyout(BJ_ST + 144, 0);
    bj_tcopyout(BJ_ST + 96, BJ_E1);
    bj_rend(320);
    return f;
}

// Fp2 d = a (u + 1) = (a0 - a1, a0 + a1).
fn bj_gen_rfp2xi() -> u64 {
    let f = bj_rbegin(128);
    bj_tload(BJ_RSI, 0);
    bj_tsubmod(BJ_RSI, BJ_E1);
    bj_tstore(1, BJ_ST, 0);
    bj_ld(BJ_RSI, BJ_RSP, BJ_SA);
    bj_tload(BJ_RSI, 0);
    bj_taddmod(BJ_RSI, BJ_E1);
    bj_tstore(0, BJ_SD, BJ_E1);
    bj_tcopyout(BJ_ST, 0);
    bj_rend(128);
    return f;
}

// Operands: argument k's element i of size sz, and frame temp i.
fn bj_pa(k: u64, sz: u64, i: u64) -> u64 {
    return BJ_PK * k + sz * i;
}

@pre(sz <= BJ_E12 && i < 64)
fn bj_tt(sz: u64, i: u64) -> u64 {
    return BJ_TK + BJ_ST + sz * i;
}

// Fp6 add / sub (op: the Fp2 routine) coefficientwise.
fn bj_gen_rfp6lin(r2: u64) -> u64 {
    let f = bj_rbegin(64);
    let i = 0;
    while i < 3 fuel 3 {
        bj_c3(r2, bj_pa(0, BJ_E2, i), bj_pa(1, BJ_E2, i), bj_pa(2, BJ_E2, i));
        i = i + 1;
    }
    bj_rend(64);
    return f;
}

// Fp6 d = a v = (xi a2, a0, a1).
fn bj_gen_rfp6v() -> u64 {
    let f = bj_rbegin(192);
    bj_c3(bj_r_fp2xi, bj_tt(BJ_E2, 0), bj_pa(1, BJ_E2, 2), 0);
    bj_copy(bj_pa(0, BJ_E2, 2), bj_pa(1, BJ_E2, 1), 12);
    bj_copy(bj_pa(0, BJ_E2, 1), bj_pa(1, BJ_E2, 0), 12);
    bj_copy(bj_pa(0, BJ_E2, 0), bj_tt(BJ_E2, 0), 12);
    bj_rend(192);
    return f;
}

// Fp6 mul (Karatsuba, 6 Fp2 products): t_i = a_i b_i,
// c0 = xi ((a1 + a2)(b1 + b2) - t1 - t2) + t0,
// c1 = (a0 + a1)(b0 + b1) - t0 - t1 + xi t2,
// c2 = (a0 + a2)(b0 + b2) - t0 - t2 + t1.
// kind 1: b = (b0, b1, 0) with b0, b1 at rbx, rcx (5 products); kind 2:
// b = (0, b1, 0) with b1 at rbx (3 products).
fn bj_gen_rfp6mul(kind: u64) -> u64 {
    let f = bj_rbegin(896);
    let m = bj_r_fp2mul;
    let ad = bj_r_fp2add;
    let sb = bj_r_fp2sub;
    let xi = bj_r_fp2xi;
    let a0 = bj_pa(1, BJ_E2, 0);
    let a1 = bj_pa(1, BJ_E2, 1);
    let a2 = bj_pa(1, BJ_E2, 2);
    let b0 = bj_pa(2, BJ_E2, 0);
    let b1 = bj_pa(2, BJ_E2, 1);
    let b2 = bj_pa(2, BJ_E2, 2);
    if kind == 1 {
        b1 = bj_pa(3, BJ_E2, 0);
    }
    let t0 = bj_tt(BJ_E2, 0);
    let t1 = bj_tt(BJ_E2, 1);
    let t2 = bj_tt(BJ_E2, 2);
    let u = bj_tt(BJ_E2, 3);
    let v = bj_tt(BJ_E2, 4);
    let c0 = bj_tt(BJ_E2, 5);
    let c1 = bj_tt(BJ_E2, 6);
    let c2 = bj_tt(BJ_E2, 7);
    if kind == 2 {
        // b1 at rbx: (xi a2 b1, a0 b1, a1 b1)
        bj_c3(m, c0, a2, b0);
        bj_c3(xi, c0, c0, 0);
        bj_c3(m, c1, a0, b0);
        bj_c3(m, c2, a1, b0);
    } else {
        bj_c3(m, t0, a0, b0);
        bj_c3(m, t1, a1, b1);
        if kind == 0 {
            bj_c3(m, t2, a2, b2);
        }
        bj_c3(ad, u, a1, a2);
        if kind == 0 {
            bj_c3(ad, v, b1, b2);
            bj_c3(m, u, u, v);
        } else {
            bj_c3(m, u, u, b1);
        }
        bj_c3(sb, u, u, t1);
        if kind == 0 {
            bj_c3(sb, u, u, t2);
        }
        bj_c3(xi, u, u, 0);
        bj_c3(ad, c0, u, t0);
        bj_c3(ad, u, a0, a1);
        bj_c3(ad, v, b0, b1);
        bj_c3(m, u, u, v);
        bj_c3(sb, u, u, t0);
        if kind == 0 {
            bj_c3(sb, u, u, t1);
            bj_c3(xi, v, t2, 0);
            bj_c3(ad, c1, u, v);
        } else {
            bj_c3(sb, c1, u, t1);
        }
        bj_c3(ad, u, a0, a2);
        if kind == 0 {
            bj_c3(ad, v, b0, b2);
            bj_c3(m, u, u, v);
            bj_c3(sb, u, u, t0);
            bj_c3(sb, u, u, t2);
        } else {
            bj_c3(m, u, u, b0);
            bj_c3(sb, u, u, t0);
        }
        bj_c3(ad, c2, u, t1);
    }
    bj_copy(bj_pa(0, BJ_E2, 0), c0, 36);
    bj_rend(896);
    return f;
}

// Fp12 mul (Karatsuba over Fp6): t0 = a0 b0, t1 = a1 b1,
// c1 = (a0 + a1)(b0 + b1) - t0 - t1, c0 = t0 + v t1.
fn bj_gen_rfp12mul() -> u64 {
    let f = bj_rbegin(1280);
    let a0 = bj_pa(1, BJ_E6, 0);
    let a1 = bj_pa(1, BJ_E6, 1);
    let b0 = bj_pa(2, BJ_E6, 0);
    let b1 = bj_pa(2, BJ_E6, 1);
    let s0 = bj_tt(BJ_E6, 0);
    let s1 = bj_tt(BJ_E6, 1);
    let s2 = bj_tt(BJ_E6, 2);
    let s3 = bj_tt(BJ_E6, 3);
    bj_c3(bj_r_fp6mul, s0, a0, b0);
    bj_c3(bj_r_fp6mul, s1, a1, b1);
    bj_c3(bj_r_fp6add, s2, a0, a1);
    bj_c3(bj_r_fp6add, s3, b0, b1);
    bj_c3(bj_r_fp6mul, s2, s2, s3);
    bj_c3(bj_r_fp6sub, s2, s2, s0);
    bj_c3(bj_r_fp6sub, s2, s2, s1);
    bj_c3(bj_r_fp6v, s3, s1, 0);
    bj_c3(bj_r_fp6add, s0, s0, s3);
    bj_copy(bj_pa(0, BJ_E6, 0), s0, 36);
    bj_copy(bj_pa(0, BJ_E6, 1), s2, 36);
    bj_rend(1280);
    return f;
}

// Fp12 sqr: t = a0 a1, c0 = (a0 + a1)(a0 + v a1) - t - v t, c1 = 2 t.
fn bj_gen_rfp12sqr() -> u64 {
    let f = bj_rbegin(1280);
    let a0 = bj_pa(1, BJ_E6, 0);
    let a1 = bj_pa(1, BJ_E6, 1);
    let s0 = bj_tt(BJ_E6, 0);
    let s1 = bj_tt(BJ_E6, 1);
    let s2 = bj_tt(BJ_E6, 2);
    let s3 = bj_tt(BJ_E6, 3);
    bj_c3(bj_r_fp6mul, s0, a0, a1);
    bj_c3(bj_r_fp6add, s1, a0, a1);
    bj_c3(bj_r_fp6v, s2, a1, 0);
    bj_c3(bj_r_fp6add, s2, s2, a0);
    bj_c3(bj_r_fp6mul, s1, s1, s2);
    bj_c3(bj_r_fp6v, s2, s0, 0);
    bj_c3(bj_r_fp6sub, s1, s1, s0);
    bj_c3(bj_r_fp6sub, s1, s1, s2);
    bj_c3(bj_r_fp6add, s3, s0, s0);
    bj_copy(bj_pa(0, BJ_E6, 0), s1, 36);
    bj_copy(bj_pa(0, BJ_E6, 1), s3, 36);
    bj_rend(1280);
    return f;
}

// One Fp4 square of the cyclotomic squaring, as ct_bp_cyc_pair: d =
// 3 (za^2 + xi zb^2), d + 2 slots = 6 za zb (xi 0) or 6 xi za zb (xi 1).
fn bj_gen_rcpair(xi: u64) -> u64 {
    let f = bj_rbegin(512);
    let ad = bj_r_fp2add;
    let t0 = bj_tt(BJ_E2, 0);
    let t1 = bj_tt(BJ_E2, 1);
    let t2 = bj_tt(BJ_E2, 2);
    let t3 = bj_tt(BJ_E2, 3);
    bj_c3(bj_r_fp2sqr, t0, bj_pa(1, 0, 0), 0);
    bj_c3(bj_r_fp2sqr, t1, bj_pa(2, 0, 0), 0);
    bj_c3(bj_r_fp2xi, t1, t1, 0);
    bj_c3(ad, t0, t0, t1);
    bj_c3(ad, t1, t0, t0);
    bj_c3(ad, bj_pa(0, BJ_E2, 0), t1, t0);
    bj_c3(bj_r_fp2mul, t2, bj_pa(1, 0, 0), bj_pa(2, 0, 0));
    if xi == 1 {
        bj_c3(bj_r_fp2xi, t2, t2, 0);
    }
    bj_c3(ad, t2, t2, t2);
    bj_c3(ad, t3, t2, t2);
    bj_c3(ad, bj_pa(0, BJ_E2, 1), t2, t3);
    bj_rend(512);
    return f;
}

// Fp2 d = r + 2 z (sub 0) or r - 2 z (sub 1).
fn bj_gen_r2z(sub: u64) -> u64 {
    let f = bj_rbegin(192);
    let r2 = bj_r_fp2add;
    if sub == 1 {
        r2 = bj_r_fp2sub;
    }
    bj_c3(r2, bj_tt(BJ_E2, 0), bj_pa(1, 0, 0), bj_pa(2, 0, 0));
    bj_c3(r2, bj_pa(0, 0, 0), bj_tt(BJ_E2, 0), bj_pa(2, 0, 0));
    bj_rend(192);
    return f;
}

// Cyclotomic squaring as bp_cyc_sqr_tl (Granger-Scott): z0 = a, z4 = a+2,
// z3 = a+4, z2 = a+6, z1 = a+8, z5 = a+10 (slots); the three Fp4 squares
// first, then each output k from its own z_k only.
fn bj_gen_rcycsqr() -> u64 {
    let f = bj_rbegin(704);
    let p = BJ_TK + BJ_ST;
    let e = BJ_E1;
    bj_c3(bj_r_cpair0, p, BJ_PK, BJ_PK + 8 * e);
    bj_c3(bj_r_cpair0, p + 4 * e, BJ_PK + 6 * e, BJ_PK + 4 * e);
    bj_c3(bj_r_cpair1, p + 8 * e, BJ_PK + 2 * e, BJ_PK + 10 * e);
    bj_c3(bj_r_sub2z, 0, p, BJ_PK);
    bj_c3(bj_r_add2z, 8 * e, p + 2 * e, BJ_PK + 8 * e);
    bj_c3(bj_r_add2z, 6 * e, p + 10 * e, BJ_PK + 6 * e);
    bj_c3(bj_r_sub2z, 4 * e, p + 8 * e, BJ_PK + 4 * e);
    bj_c3(bj_r_sub2z, 2 * e, p + 4 * e, BJ_PK + 2 * e);
    bj_c3(bj_r_add2z, 10 * e, p + 6 * e, BJ_PK + 10 * e);
    bj_rend(704);
    return f;
}

// f *= l for a Miller line l = c0 + c1 v + c3 v w (slots l, l + 2, l + 8),
// as bp_fp12_mul_line_tl: aa = f0 (c0 + c1 v), bb = f1 (c3 v),
// f1 = (f0 + f1)(c0 + (c1 + c3) v) - aa - bb, f0 = aa + v bb.
fn bj_gen_rmulline() -> u64 {
    let f = bj_rbegin(1088);
    let e = BJ_E1;
    let f0 = bj_pa(0, BJ_E6, 0);
    let f1 = bj_pa(0, BJ_E6, 1);
    let s0 = bj_tt(BJ_E6, 0);
    let s1 = bj_tt(BJ_E6, 1);
    let s2 = bj_tt(BJ_E6, 2);
    let ls = bj_tt(BJ_E6, 3);
    bj_c4(bj_r_fp6m01, s0, f0, BJ_PK, BJ_PK + 2 * e);
    bj_c3(bj_r_fp6m1, s1, f1, BJ_PK + 8 * e);
    bj_c3(bj_r_fp2add, ls, BJ_PK + 8 * e, BJ_PK + 2 * e);
    bj_c3(bj_r_fp6add, s2, f1, f0);
    bj_c4(bj_r_fp6m01, s2, s2, BJ_PK, ls);
    bj_c3(bj_r_fp6sub, s2, s2, s0);
    bj_c3(bj_r_fp6sub, s2, s2, s1);
    bj_c3(bj_r_fp6v, s1, s1, 0);
    bj_c3(bj_r_fp6add, s0, s0, s1);
    bj_copy(f0, s0, 36);
    bj_copy(f1, s2, 36);
    bj_rend(1088);
    return f;
}

// ---- points and powers ----

// Inline Fp operands: bj_ob / bj_od = the base register and displacement
// of operand op (the frame temp, an absolute slot through reg, or a saved
// address through reg).
var bj_ob: u64;
var bj_od: u64;

fn bj_obase(op: u64, reg: u64) -> u64 {
    let k = op >> 24;
    let off = op & 16777215;
    if k == 15 {
        bj_ob = BJ_RSP;
        bj_od = off;
        return 0;
    }
    if k == 14 {
        bj_movi(reg, bj_fe + off);
        bj_ob = reg;
        bj_od = 0;
        return 0;
    }
    bj_ld(reg, BJ_RSP, 8 * k);
    bj_ob = reg;
    bj_od = off;
    return 0;
}

// Store t0..t5 to operand op (a frame temp or a saved address).
fn bj_ostore(op: u64) -> u64 {
    let k = op >> 24;
    let off = op & 16777215;
    if k == 15 {
        return bj_tstore(1, off, 0);
    }
    return bj_tstore(0, 8 * k, off);
}

// d = a op b over Fp (lvl 1, inline) or Fp2 (lvl 2, the Fp2 routines):
// op 0 mul, 1 add, 2 sub, 3 sqr (b unused), 4 times 3b (b unused; the
// curve constant 3b, or 3b (u + 1) on the twist, as ct_g1_mulb3 /
// ct_g2_mulb3).
fn bj_fop(lvl: u64, op: u64, d: u64, a: u64, b: u64) -> u64 {
    let b3 = BJ_AK + S_B31M * BJ_E1;
    if lvl == 2 {
        if op == 0 { return bj_c3(bj_r_fp2mul, d, a, b); }
        if op == 1 { return bj_c3(bj_r_fp2add, d, a, b); }
        if op == 2 { return bj_c3(bj_r_fp2sub, d, a, b); }
        if op == 3 { return bj_c3(bj_r_fp2sqr, d, a, 0); }
        bj_c3(bj_r_mul, d, a, b3);
        bj_c3(bj_r_mul, wadd(d, BJ_E1), wadd(a, BJ_E1), b3);
        return bj_c3(bj_r_fp2xi, d, d, 0);
    }
    if op == 4 {
        b = b3;
        op = 0;
    }
    if op == 3 {
        bj_obase(a, BJ_RSI);
        bj_mont(1, bj_ob, bj_od, bj_ob, bj_od, 0, 0, 0, 0);
        return bj_ostore(d);
    }
    if op == 0 {
        bj_obase(a, BJ_RSI);
        let ab = bj_ob;
        let ad = bj_od;
        bj_obase(b, BJ_RBX);
        bj_mont(1, ab, ad, bj_ob, bj_od, 0, 0, 0, 0);
        return bj_ostore(d);
    }
    bj_obase(a, BJ_RSI);
    bj_tload(bj_ob, bj_od);
    bj_obase(b, BJ_RBX);
    if op == 1 {
        bj_taddmod(bj_ob, bj_od);
    } else {
        bj_tsubmod(bj_ob, bj_od);
    }
    return bj_ostore(d);
}

// Complete addition (Renes-Costello-Batina algorithm 7, a = 0) as
// ct_g1_add_tl / ct_g2_add_tl, d = p + q, on G1 (lvl 1) or G2 (lvl 2).
fn bj_gen_rpadd(lvl: u64) -> u64 {
    let f = bj_rbegin(896);
    let e = BJ_E1 * lvl;
    let x1 = BJ_PK;
    let y1 = BJ_PK + e;
    let z1 = BJ_PK + 2 * e;
    let x2 = 2 * BJ_PK;
    let y2 = 2 * BJ_PK + e;
    let z2 = 2 * BJ_PK + 2 * e;
    let t0 = bj_tt(e, 0);
    let t1 = bj_tt(e, 1);
    let t2 = bj_tt(e, 2);
    let t3 = bj_tt(e, 3);
    let t4 = bj_tt(e, 4);
    let x3 = bj_tt(e, 5);
    let y3 = bj_tt(e, 6);
    let z3 = bj_tt(e, 7);
    bj_fop(lvl, 0, t0, x1, x2);
    bj_fop(lvl, 0, t1, y1, y2);
    bj_fop(lvl, 0, t2, z1, z2);
    bj_fop(lvl, 1, t3, x1, y1);
    bj_fop(lvl, 1, t4, x2, y2);
    bj_fop(lvl, 0, t3, t3, t4);
    bj_fop(lvl, 1, t4, t0, t1);
    bj_fop(lvl, 2, t3, t3, t4);
    bj_fop(lvl, 1, t4, y1, z1);
    bj_fop(lvl, 1, x3, y2, z2);
    bj_fop(lvl, 0, t4, t4, x3);
    bj_fop(lvl, 1, x3, t1, t2);
    bj_fop(lvl, 2, t4, t4, x3);
    bj_fop(lvl, 1, x3, x1, z1);
    bj_fop(lvl, 1, y3, x2, z2);
    bj_fop(lvl, 0, x3, x3, y3);
    bj_fop(lvl, 1, y3, t0, t2);
    bj_fop(lvl, 2, y3, x3, y3);
    bj_fop(lvl, 1, x3, t0, t0);
    bj_fop(lvl, 1, t0, x3, t0);
    bj_fop(lvl, 4, t2, t2, 0);
    bj_fop(lvl, 1, z3, t1, t2);
    bj_fop(lvl, 2, t1, t1, t2);
    bj_fop(lvl, 4, y3, y3, 0);
    bj_fop(lvl, 0, x3, t4, y3);
    bj_fop(lvl, 0, t2, t3, t1);
    bj_fop(lvl, 2, x3, t2, x3);
    bj_fop(lvl, 0, y3, y3, t0);
    bj_fop(lvl, 0, t1, t1, z3);
    bj_fop(lvl, 1, y3, t1, y3);
    bj_fop(lvl, 0, t0, t0, t3);
    bj_fop(lvl, 0, z3, z3, t4);
    bj_fop(lvl, 1, z3, z3, t0);
    bj_copy(0, x3, 18 * lvl);
    bj_rend(896);
    return f;
}

// Complete doubling (Renes-Costello-Batina algorithm 9, a = 0) as
// ct_g1_dbl_tl / ct_g2_dbl_tl.
fn bj_gen_rpdbl(lvl: u64) -> u64 {
    let f = bj_rbegin(896);
    let e = BJ_E1 * lvl;
    let x = BJ_PK;
    let y = BJ_PK + e;
    let z = BJ_PK + 2 * e;
    let t0 = bj_tt(e, 0);
    let t1 = bj_tt(e, 1);
    let t2 = bj_tt(e, 2);
    let x3 = bj_tt(e, 5);
    let y3 = bj_tt(e, 6);
    let z3 = bj_tt(e, 7);
    bj_fop(lvl, 3, t0, y, 0);
    bj_fop(lvl, 1, z3, t0, t0);
    bj_fop(lvl, 1, z3, z3, z3);
    bj_fop(lvl, 1, z3, z3, z3);
    bj_fop(lvl, 0, t1, y, z);
    bj_fop(lvl, 3, t2, z, 0);
    bj_fop(lvl, 4, t2, t2, 0);
    bj_fop(lvl, 0, x3, t2, z3);
    bj_fop(lvl, 1, y3, t0, t2);
    bj_fop(lvl, 0, z3, t1, z3);
    bj_fop(lvl, 1, t1, t2, t2);
    bj_fop(lvl, 1, t2, t1, t2);
    bj_fop(lvl, 2, t0, t0, t2);
    bj_fop(lvl, 0, y3, t0, y3);
    bj_fop(lvl, 1, y3, x3, y3);
    bj_fop(lvl, 0, t1, x, y);
    bj_fop(lvl, 0, x3, t0, t1);
    bj_fop(lvl, 1, x3, x3, x3);
    bj_copy(0, x3, 18 * lvl);
    bj_rend(896);
    return f;
}

// The public exponent of bj_gen_rpow (raw limbs).
var bj_ex: [u64; 6];

fn bj_ebit(i: u64) -> u64 {
    if i >= 384 {
        return 0;
    }
    return (bj_ex[i / 64] >> (i % 64)) & 1;
}

// d = a^e for the public exponent in bj_ex: left-to-right sliding windows
// of up to 5 bits over the odd powers a, a^3, ..., a^31, on the lazy
// products (every value below 2p) and one subtraction at the end. The chain depends
// only on e, so the code is the same for every a.
fn bj_gen_rpow() -> u64 {
    let f = bj_rbegin(1024);
    let acc = bj_tt(BJ_E1, 0);
    let a2 = bj_tt(BJ_E1, 1);
    bj_copy(bj_tt(BJ_E1, 2), BJ_PK, 6);
    bj_c3(bj_r_sqrl, a2, bj_tt(BJ_E1, 2), 0);
    let k = 1;
    while k < 16 fuel 15 {
        bj_c3(bj_r_mull, bj_tt(BJ_E1, 2 + k), bj_tt(BJ_E1, 1 + k), a2);
        k = k + 1;
    }
    let top = 383;
    while top > 0 && bj_ebit(top) == 0 fuel 384 {
        top = top - 1;
    }
    let i = top + 1;
    let started = 0;
    let n = 0;
    while i > 0 && n < 400 fuel 400 {
        n = n + 1;
        if bj_ebit(i - 1) == 0 {
            bj_c3(bj_r_sqrl, acc, acc, 0);
            i = i - 1;
        } else {
            let j = 0;
            if i > 5 {
                j = i - 5;
            }
            let c = 0;
            while c < 5 && j < i && bj_ebit(j) == 0 fuel 5 {
                j = j + 1;
                c = c + 1;
            }
            let v = 0;
            let b = i;
            c = 0;
            while c < 5 && b > j fuel 5 {
                v = ((v * 2) | bj_ebit(b - 1)) & 31;
                b = b - 1;
                c = c + 1;
            }
            if started == 1 {
                let s = 0;
                while s < 5 && j + s < i fuel 5 {
                    bj_c3(bj_r_sqrl, acc, acc, 0);
                    s = s + 1;
                }
                bj_c3(bj_r_mull, acc, acc, bj_tt(BJ_E1, 2 + v / 2));
            } else {
                bj_copy(acc, bj_tt(BJ_E1, 2 + v / 2), 6);
                started = 1;
            }
            i = j;
        }
    }
    bj_c3(bj_r_red, 0, acc, 0);
    bj_rend(1024);
    return f;
}

// bj_ex = p - 2 (kind 0), (p + 1) / 4 (1) or (p - 3) / 4 (2).
fn bj_setex(kind: u64) -> u64 {
    bj_ex[0] = BFP_P0;
    bj_ex[1] = BFP_P1;
    bj_ex[2] = BFP_P2;
    bj_ex[3] = BFP_P3;
    bj_ex[4] = BFP_P4;
    bj_ex[5] = BFP_P5;
    if kind == 0 {
        bj_ex[0] = BFP_P0 - 2;
        return 0;
    }
    bj_ex[0] = BFP_P0 + 1;
    let i = 0;
    while i < 5 fuel 5 {
        bj_ex[i] = (bj_ex[i] >> 2) | (bj_ex[i + 1] << 62);
        i = i + 1;
    }
    bj_ex[5] = bj_ex[5] >> 2;
    if kind == 2 {
        bj_ex[0] = wsub(bj_ex[0], 1);
    }
    return 0;
}

// ---- Fp inversion by safegcd (ct_fp_inv; tl0 body: bls12381_fp.tl's
// ct_fp_inv_tl, step for step) ----
// The routine keeps f, g, d, e (7 signed 62-bit limbs each) and zeta in its
// frame and calls the batch routine 15 times; a batch runs 59 divsteps on
// the low limbs of f and g in registers (masks, no branches: f r8, g r9,
// u v q r r10..r13, zeta r14, the swap mask r15), then applies the matrix
// with one-operand imul (signed 64 x 64 -> 128). The batch has no frame of
// its own: the caller's is at rsp + 8. Data (p in 62-bit limbs, p^-1 mod
// 2^62, R^3 mod p) sits in the page before the code, read RIP-relative.
const BJ_IF = 64;
const BJ_IG = 120;
const BJ_ID = 176;
const BJ_IE = 232;
const BJ_IZ = 288;
const BJ_IX = 296;
const BJ_IFRAME = 384;
var bj_r_ibatch: u64;
var bj_c_ip: u64;
var bj_c_ir3: u64;
var bj_iw: [u64; 8];

// imul qword [base + disp]: rdx:rax = rax [base + disp], signed.
fn bj_imul1m(base: u64, disp: u64) -> u64 {
    bj_rexw(0, base);
    bj_b(0xf7);
    return bj_mem(5, base, disp);
}

// shrd dst, src, n
fn bj_ishrd(dst: u64, src: u64, n: u64) -> u64 {
    bj_rexw(src, dst);
    bj_b(0x0f);
    bj_b(0xac);
    bj_modrr(src, dst);
    return bj_b(n);
}

// shl (ext 4), shr (5) or sar (7) r, n
fn bj_ishift(ext: u64, r: u64, n: u64) -> u64 {
    bj_rexw(0, r);
    bj_b(0xc1);
    bj_modrr(ext, r);
    return bj_b(n);
}

// R^3 mod p (R = 2^384) into bj_iw by 1152 doublings of 1 mod p.
@total fn bj_ir3() -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        bj_iw[i] = 0;
        i = i + 1;
    }
    bj_iw[0] = 1;
    let k = 0;
    while k < 1152 fuel 1152 {
        let c = 0;
        i = 0;
        while i < 6 fuel 6 {
            let w = bj_iw[i];
            bj_iw[i] = (w << 1) | c;
            c = w >> 63;
            i = i + 1;
        }
        bj_iw[6] = sbb(bj_iw[0], BFP_P0, 0);
        bj_iw[7] = sbb(bj_iw[1], BFP_P1, carry());
        let s2 = sbb(bj_iw[2], BFP_P2, carry());
        let s3 = sbb(bj_iw[3], BFP_P3, carry());
        let s4 = sbb(bj_iw[4], BFP_P4, carry());
        let s5 = sbb(bj_iw[5], BFP_P5, carry());
        if carry() == 0 {
            bj_iw[0] = bj_iw[6];
            bj_iw[1] = bj_iw[7];
            bj_iw[2] = s2;
            bj_iw[3] = s3;
            bj_iw[4] = s4;
            bj_iw[5] = s5;
        }
        k = k + 1;
    }
    return 0;
}

// The data words: p's 62-bit limbs and p^-1 mod 2^62 (ct_bfi_load's
// bfi_p) at bj_c_ip, R^3 mod p at bj_c_ir3.
fn bj_gen_idata() -> u64 {
    ct_bfi_load(S_ZERO);
    bj_c_ip = bj_pos;
    let i = 0;
    while i < 8 fuel 8 {
        bj_q64(bfi_p[i]);
        i = i + 1;
    }
    bj_ir3();
    bj_c_ir3 = bj_pos;
    i = 0;
    while i < 6 fuel 6 {
        bj_q64(bj_iw[i]);
        i = i + 1;
    }
    return 0;
}

// acc (lo, hi) (+)= rax [base + disp] through rdx (first: mov instead).
fn bj_imac(lo: u64, hi: u64, x: u64, base: u64, disp: u64, first: u64) -> u64 {
    bj_mov(BJ_RAX, x);
    bj_imul1m(base, disp);
    if first == 1 {
        bj_mov(lo, BJ_RAX);
        return bj_mov(hi, BJ_RDX);
    }
    bj_alu(BJ_ADD, lo, BJ_RAX);
    return bj_alu(BJ_ADC, hi, BJ_RDX);
}

// (lo, hi) >>= 62, arithmetic.
fn bj_ishr(lo: u64, hi: u64) -> u64 {
    bj_ishrd(lo, hi, 62);
    return bj_ishift(7, hi, 62);
}

// [rsp + off] = lo & M62 (rsi), through rbx.
fn bj_istm(off: u64, lo: u64) -> u64 {
    bj_mov(BJ_RBX, lo);
    bj_alu(BJ_AND, BJ_RBX, BJ_RSI);
    return bj_st(BJ_RSP, off, BJ_RBX);
}

// One batch (ct_bfi_divsteps, ct_bfi_fg, ct_bfi_de) on the caller's frame.
fn bj_gen_ribatch() -> u64 {
    let f = bj_pos;
    let o = 8;
    bj_ld(8, BJ_RSP, o + BJ_IF);
    bj_ld(9, BJ_RSP, o + BJ_IG);
    bj_ld(14, BJ_RSP, o + BJ_IZ);
    bj_movi(10, 8);
    bj_alu(BJ_XOR, 11, 11);
    bj_alu(BJ_XOR, 12, 12);
    bj_movi(13, 8);
    let i = 0;
    while i < BFI_NS fuel 59 {
        // r15 = zeta < 0; f, u, v negated by it into rdx rsi rdi (off
        // g's chain: when g is even the masked sums below drop them)
        bj_mov(15, 14);
        bj_ishift(7, 15, 63);
        bj_mov(BJ_RDX, 8);
        bj_alu(BJ_XOR, BJ_RDX, 15);
        bj_alu(BJ_SUB, BJ_RDX, 15);
        bj_mov(BJ_RSI, 10);
        bj_alu(BJ_XOR, BJ_RSI, 15);
        bj_alu(BJ_SUB, BJ_RSI, 15);
        bj_mov(BJ_RDI, 11);
        bj_alu(BJ_XOR, BJ_RDI, 15);
        bj_alu(BJ_SUB, BJ_RDI, 15);
        // rax = m2 (g odd), r15 = c (g odd and zeta < 0)
        bj_mov(BJ_RAX, 9);
        bj_immop(4, BJ_RAX, 1);
        bj_neg(BJ_RAX);
        bj_alu(BJ_AND, 15, BJ_RAX);
        // g += (c ? -f : f) & m2, q, r likewise from u, v
        bj_alu(BJ_AND, BJ_RDX, BJ_RAX);
        bj_alu(BJ_ADD, 9, BJ_RDX);
        bj_alu(BJ_AND, BJ_RSI, BJ_RAX);
        bj_alu(BJ_ADD, 12, BJ_RSI);
        bj_alu(BJ_AND, BJ_RDI, BJ_RAX);
        bj_alu(BJ_ADD, 13, BJ_RDI);
        // zeta = (zeta ^ c) - 1
        bj_alu(BJ_XOR, 14, 15);
        bj_immop(5, 14, 1);
        // f += g & c, u += q & c, v += r & c
        bj_mov(BJ_RDX, 9);
        bj_alu(BJ_AND, BJ_RDX, 15);
        bj_alu(BJ_ADD, 8, BJ_RDX);
        bj_mov(BJ_RSI, 12);
        bj_alu(BJ_AND, BJ_RSI, 15);
        bj_alu(BJ_ADD, 10, BJ_RSI);
        bj_mov(BJ_RDI, 13);
        bj_alu(BJ_AND, BJ_RDI, 15);
        bj_alu(BJ_ADD, 11, BJ_RDI);
        // g >>= 1, u <<= 1, v <<= 1
        bj_ishift(5, 9, 1);
        bj_alu(BJ_ADD, 10, 10);
        bj_alu(BJ_ADD, 11, 11);
        i = i + 1;
    }
    bj_st(BJ_RSP, o + BJ_IZ, 14);
    bj_movi(BJ_RSI, BFI_M62);
    // (f, g): cf r8:r9, cg r14:r15
    i = 0;
    while i < 7 fuel 7 {
        let fi = o + BJ_IF + 8 * i;
        let gi = o + BJ_IG + 8 * i;
        bj_imac(8, 9, 10, BJ_RSP, fi, i == 0);
        bj_imac(8, 9, 11, BJ_RSP, gi, 0);
        bj_imac(14, 15, 12, BJ_RSP, fi, i == 0);
        bj_imac(14, 15, 13, BJ_RSP, gi, 0);
        if i > 0 {
            bj_istm(fi - 8, 8);
            bj_istm(gi - 8, 14);
        }
        bj_ishr(8, 9);
        bj_ishr(14, 15);
        i = i + 1;
    }
    bj_st(BJ_RSP, o + BJ_IF + 48, 8);
    bj_st(BJ_RSP, o + BJ_IG + 48, 14);
    // (d, e): md rbp, me rdi (sd, se: the signs of d and e)
    bj_ld(BJ_RBP, BJ_RSP, o + BJ_ID + 48);
    bj_ishift(7, BJ_RBP, 63);
    bj_ld(BJ_RDI, BJ_RSP, o + BJ_IE + 48);
    bj_ishift(7, BJ_RDI, 63);
    bj_mov(BJ_RBX, 10);
    bj_alu(BJ_AND, BJ_RBX, BJ_RBP);
    bj_mov(BJ_RCX, 11);
    bj_alu(BJ_AND, BJ_RCX, BJ_RDI);
    bj_alu(BJ_ADD, BJ_RBX, BJ_RCX);
    bj_alu(BJ_AND, BJ_RBP, 12);
    bj_alu(BJ_AND, BJ_RDI, 13);
    bj_alu(BJ_ADD, BJ_RDI, BJ_RBP);
    bj_mov(BJ_RBP, BJ_RBX);
    i = 0;
    while i < 7 fuel 7 {
        let di = o + BJ_ID + 8 * i;
        let ei = o + BJ_IE + 8 * i;
        bj_imac(8, 9, 10, BJ_RSP, di, i == 0);
        bj_imac(8, 9, 11, BJ_RSP, ei, 0);
        bj_imac(14, 15, 12, BJ_RSP, di, i == 0);
        bj_imac(14, 15, 13, BJ_RSP, ei, 0);
        if i == 0 {
            // md -= (pinv cd + md) & M62, me likewise
            bj_mov(BJ_RBX, 8);
            bj_imulm(BJ_RBX, BJ_RIP, bj_c_ip + 56);
            bj_alu(BJ_ADD, BJ_RBX, BJ_RBP);
            bj_alu(BJ_AND, BJ_RBX, BJ_RSI);
            bj_alu(BJ_SUB, BJ_RBP, BJ_RBX);
            bj_mov(BJ_RBX, 14);
            bj_imulm(BJ_RBX, BJ_RIP, bj_c_ip + 56);
            bj_alu(BJ_ADD, BJ_RBX, BJ_RDI);
            bj_alu(BJ_AND, BJ_RBX, BJ_RSI);
            bj_alu(BJ_SUB, BJ_RDI, BJ_RBX);
        }
        bj_imac(8, 9, BJ_RBP, BJ_RIP, bj_c_ip + 8 * i, 0);
        bj_imac(14, 15, BJ_RDI, BJ_RIP, bj_c_ip + 8 * i, 0);
        if i > 0 {
            bj_istm(di - 8, 8);
            bj_istm(ei - 8, 14);
        }
        bj_ishr(8, 9);
        bj_ishr(14, 15);
        i = i + 1;
    }
    bj_st(BJ_RSP, o + BJ_ID + 48, 8);
    bj_st(BJ_RSP, o + BJ_IE + 48, 14);
    bj_b(0xc3);
    return f;
}

// r8..r13 += [rip + BJ_CP] & rax (r14 += carry when top), through rbx rcx
// rdx rsi rdi rbp (r15 = 0).
fn bj_iaddp(top: u64) -> u64 {
    bj_s[0] = BJ_RBX;
    bj_s[1] = BJ_RCX;
    bj_s[2] = BJ_RDX;
    bj_s[3] = BJ_RSI;
    bj_s[4] = BJ_RDI;
    bj_s[5] = BJ_RBP;
    let i = 0;
    while i < 6 fuel 6 {
        bj_ld(bj_s[i], BJ_RIP, BJ_CP + 8 * i);
        bj_alu(BJ_AND, bj_s[i], BJ_RAX);
        i = i + 1;
    }
    bj_alu(BJ_ADD, 8, bj_s[0]);
    i = 1;
    while i < 6 fuel 6 {
        bj_alu(BJ_ADC, 8 + i, bj_s[i]);
        i = i + 1;
    }
    if top == 1 {
        bj_alu(BJ_ADC, 14, 15);
    }
    return 0;
}

// d = 1 / a as ct_fp_inv_tl.
fn bj_gen_rinv() -> u64 {
    bj_gen_idata();
    bj_r_ibatch = bj_gen_ribatch();
    let f = bj_rbegin(BJ_IFRAME);
    // g = a mod p in 62-bit limbs
    bj_tload(BJ_RSI, 0);
    bj_condsub();
    bj_movi(BJ_RSI, BFI_M62);
    bj_mov(BJ_RAX, 8);
    bj_alu(BJ_AND, BJ_RAX, BJ_RSI);
    bj_st(BJ_RSP, BJ_IG, BJ_RAX);
    let i = 1;
    while i < 6 fuel 5 {
        bj_mov(BJ_RAX, 7 + i);
        bj_ishrd(BJ_RAX, 8 + i, 64 - 2 * i);
        bj_alu(BJ_AND, BJ_RAX, BJ_RSI);
        bj_st(BJ_RSP, BJ_IG + 8 * i, BJ_RAX);
        i = i + 1;
    }
    bj_mov(BJ_RAX, 13);
    bj_ishift(5, BJ_RAX, 52);
    bj_st(BJ_RSP, BJ_IG + 48, BJ_RAX);
    // f = p, d = 0, e = 1, zeta = -1
    bj_alu(BJ_XOR, BJ_RDX, BJ_RDX);
    i = 0;
    while i < 7 fuel 7 {
        bj_ld(BJ_RAX, BJ_RIP, bj_c_ip + 8 * i);
        bj_st(BJ_RSP, BJ_IF + 8 * i, BJ_RAX);
        bj_st(BJ_RSP, BJ_ID + 8 * i, BJ_RDX);
        bj_st(BJ_RSP, BJ_IE + 8 * i, BJ_RDX);
        i = i + 1;
    }
    bj_movi(BJ_RAX, 1);
    bj_st(BJ_RSP, BJ_IE, BJ_RAX);
    bj_movi(BJ_RAX, ALL1);
    bj_st(BJ_RSP, BJ_IZ, BJ_RAX);
    i = 0;
    while i < BFI_NB fuel 15 {
        bj_call(bj_r_ibatch);
        i = i + 1;
    }
    // d as 7 two's complement words in r8..r14
    // (word i = d_i >> 2i + d_{i+1} << (62 - 2i), the bits disjoint)
    i = 0;
    while i < 6 fuel 6 {
        bj_ld(8 + i, BJ_RSP, BJ_ID + 8 * i + 8);
        bj_ishift(4, 8 + i, 62 - 2 * i);
        bj_ld(BJ_RAX, BJ_RSP, BJ_ID + 8 * i);
        if i > 0 {
            bj_ishift(5, BJ_RAX, 2 * i);
        }
        bj_alu(BJ_ADD, 8 + i, BJ_RAX);
        i = i + 1;
    }
    bj_ld(14, BJ_RSP, BJ_ID + 48);
    bj_ishift(7, 14, 12);
    bj_alu(BJ_XOR, 15, 15);
    // + p if negative
    bj_mov(BJ_RAX, 14);
    bj_ishift(7, BJ_RAX, 63);
    bj_iaddp(1);
    // negated if f < 0: (w ^ n) - n
    bj_ld(BJ_RAX, BJ_RSP, BJ_IF + 48);
    bj_ishift(7, BJ_RAX, 63);
    i = 0;
    while i < 7 fuel 7 {
        bj_alu(BJ_XOR, 8 + i, BJ_RAX);
        i = i + 1;
    }
    bj_alu(BJ_SUB, 8, BJ_RAX);
    i = 1;
    while i < 7 fuel 6 {
        bj_alu(BJ_SBB, 8 + i, BJ_RAX);
        i = i + 1;
    }
    // + p if negative
    bj_mov(BJ_RAX, 14);
    bj_ishift(7, BJ_RAX, 63);
    bj_iaddp(0);
    i = 0;
    while i < 6 fuel 6 {
        bj_st(BJ_RSP, BJ_IX + 8 * i, 8 + i);
        i = i + 1;
    }
    // d = x R^3 / R
    bj_mont(1, BJ_RSP, BJ_IX, BJ_RIP, bj_c_ir3, 0, 0, 0, 0);
    bj_tstore(0, BJ_SD, 0);
    bj_rend(BJ_IFRAME);
    return f;
}

// ---- x^2 a on G1 in Jacobian coordinates (the subgroup check's chain) ----

const BJ_OR = 0x09;

// neg r (CF = r != 0)
fn bj_neg(r: u64) -> u64 {
    bj_rexw(0, r);
    bj_b(0xf7);
    return bj_modrr(3, r);
}

// The chain's Fp values are lazy: below 2p, never reduced in between (4p <
// 2^384): products without their final subtractions, sums and differences
// brought back below 2p against 2p (bj_c2p: its page offset); the chain
// reduces X, Y, Z once at the end, so its result is the tl0 body's.
var bj_c2p: u64;

// t0..t5 = t0..t5 - the constant at page offset off when that does not
// borrow (bj_condsub against any constant), through rax rdi rsi rbx rcx rbp.
fn bj_condsubk(off: u64) -> u64 {
    bj_s[0] = BJ_RAX;
    bj_s[1] = BJ_RDI;
    bj_s[2] = BJ_RSI;
    bj_s[3] = BJ_RBX;
    bj_s[4] = BJ_RCX;
    bj_s[5] = BJ_RBP;
    let i = 0;
    while i < 6 fuel 6 {
        bj_mov(bj_s[i], bj_t[i]);
        i = i + 1;
    }
    bj_alum(BJ_SUB, bj_s[0], BJ_RIP, off);
    i = 1;
    while i < 6 fuel 6 {
        bj_alum(BJ_SBB, bj_s[i], BJ_RIP, off + 8 * i);
        i = i + 1;
    }
    i = 0;
    while i < 6 fuel 6 {
        bj_cmov(3, bj_t[i], bj_s[i]);
        i = i + 1;
    }
    return 0;
}

// t = t - [base + disp], plus 2p when that borrows (both below 2p: the
// result is too), through rax rdi rdx r14 r15 rcx rbp.
fn bj_tsub2p(base: u64, disp: u64) -> u64 {
    bj_tchain(BJ_SUB, base, disp);
    bj_alu(BJ_SBB, BJ_RAX, BJ_RAX);
    bj_s[0] = BJ_RDI;
    bj_s[1] = BJ_RDX;
    bj_s[2] = BJ_R14;
    bj_s[3] = BJ_R15;
    bj_s[4] = BJ_RCX;
    bj_s[5] = BJ_RBP;
    let i = 0;
    while i < 6 fuel 6 {
        bj_ld(bj_s[i], BJ_RIP, bj_c2p + 8 * i);
        bj_alu(BJ_AND, bj_s[i], BJ_RAX);
        i = i + 1;
    }
    bj_alu(BJ_ADD, bj_t[0], bj_s[0]);
    i = 1;
    while i < 6 fuel 6 {
        bj_alu(BJ_ADC, bj_t[i], bj_s[i]);
        i = i + 1;
    }
    return 0;
}

// Lazy d = a op b over Fp, inline: op 0 mul, 1 add, 2 sub, 3 sqr (b
// unused); inputs and output below 2p.
fn bj_lfop(op: u64, d: u64, a: u64, b: u64) -> u64 {
    bj_obase(a, BJ_RSI);
    if op == 0 || op == 3 {
        let ab = bj_ob;
        let ad = bj_od;
        if op == 0 {
            bj_obase(b, BJ_RBX);
        }
        bj_lazy = 1;
        bj_mont(1, ab, ad, bj_ob, bj_od, 0, 0, 0, 0);
        bj_lazy = 0;
        return bj_ostore(d);
    }
    bj_tload(bj_ob, bj_od);
    bj_obase(b, BJ_RBX);
    if op == 1 {
        bj_tchain(BJ_ADD, bj_ob, bj_od);
        bj_condsubk(bj_c2p);
    } else {
        bj_tsub2p(bj_ob, bj_od);
    }
    return bj_ostore(d);
}

// Doubling dbl-2009-l (2M + 5S) in place on the state at rdi (X, Y, Z),
// as g1_mul_x2_jac_tl, on lazy values. 2p, the lazy sums' constant, goes
// into the page ahead of it (data between routines).
fn bj_gen_rjdbl() -> u64 {
    bj_c2p = bj_pos;
    bj_q64(BFP_P0 << 1);
    bj_q64((BFP_P1 << 1) | (BFP_P0 >> 63));
    bj_q64((BFP_P2 << 1) | (BFP_P1 >> 63));
    bj_q64((BFP_P3 << 1) | (BFP_P2 >> 63));
    bj_q64((BFP_P4 << 1) | (BFP_P3 >> 63));
    bj_q64((BFP_P5 << 1) | (BFP_P4 >> 63));
    let f = bj_rbegin(448);
    let x = 0;
    let y = BJ_E1;
    let z = 2 * BJ_E1;
    let t0 = bj_tt(BJ_E1, 0);
    let t1 = bj_tt(BJ_E1, 1);
    let t2 = bj_tt(BJ_E1, 2);
    let t3 = bj_tt(BJ_E1, 3);
    let t4 = bj_tt(BJ_E1, 4);
    let t5 = bj_tt(BJ_E1, 5);
    bj_lfop(0, t5, y, z);
    bj_lfop(1, z, t5, t5);
    bj_lfop(3, t0, x, 0);
    bj_lfop(3, t1, y, 0);
    bj_lfop(3, t2, t1, 0);
    bj_lfop(1, t3, x, t1);
    bj_lfop(3, t3, t3, 0);
    bj_lfop(2, t3, t3, t0);
    bj_lfop(2, t3, t3, t2);
    bj_lfop(1, t3, t3, t3);
    bj_lfop(1, t4, t0, t0);
    bj_lfop(1, t4, t4, t0);
    bj_lfop(3, t5, t4, 0);
    bj_lfop(2, x, t5, t3);
    bj_lfop(2, x, x, t3);
    bj_lfop(2, t3, t3, x);
    bj_lfop(0, y, t4, t3);
    bj_lfop(1, t2, t2, t2);
    bj_lfop(1, t2, t2, t2);
    bj_lfop(1, t2, t2, t2);
    bj_lfop(2, y, y, t2);
    bj_rend(448);
    return f;
}

// Mixed addition madd-2007-bl (7M + 4S) of the affine point at rsi to the
// state at rdi (X, Y, Z, then a counter word at 3 slots), as
// g1_mul_x2_jac_tl, on lazy values: the counter counts the additions that
// met x_a Z^2 == X (the exceptional case: the lazy difference is 0 or p).
fn bj_gen_rjmadd() -> u64 {
    let f = bj_rbegin(448);
    let x = 0;
    let y = BJ_E1;
    let z = 2 * BJ_E1;
    let ax = BJ_PK;
    let ay = BJ_PK + BJ_E1;
    let t0 = bj_tt(BJ_E1, 0);
    let t1 = bj_tt(BJ_E1, 1);
    let t2 = bj_tt(BJ_E1, 2);
    let t3 = bj_tt(BJ_E1, 3);
    let t4 = bj_tt(BJ_E1, 4);
    let t5 = bj_tt(BJ_E1, 5);
    let t6 = bj_tt(BJ_E1, 6);
    bj_lfop(3, t0, z, 0);
    bj_lfop(0, t1, ax, t0);
    bj_lfop(0, t2, ay, z);
    bj_lfop(0, t2, t2, t0);
    bj_lfop(2, t1, t1, x);
    // counter += (t1 == 0 mod p): reduce a copy, then or its limbs
    bj_tload(BJ_RSP, BJ_ST + BJ_E1);
    bj_condsub();
    bj_mov(BJ_RAX, bj_t[0]);
    let i = 1;
    while i < 6 fuel 5 {
        bj_alu(BJ_OR, BJ_RAX, bj_t[i]);
        i = i + 1;
    }
    bj_neg(BJ_RAX);
    bj_alu(BJ_SBB, BJ_RAX, BJ_RAX);
    bj_ld(BJ_RDX, BJ_RSP, BJ_SD);
    bj_ld(BJ_RCX, BJ_RDX, 3 * BJ_E1);
    bj_immop(0, BJ_RCX, 1);
    bj_alu(BJ_ADD, BJ_RCX, BJ_RAX);
    bj_st(BJ_RDX, 3 * BJ_E1, BJ_RCX);
    bj_lfop(3, t3, t1, 0);
    bj_lfop(1, t4, t3, t3);
    bj_lfop(1, t4, t4, t4);
    bj_lfop(0, t5, t1, t4);
    bj_lfop(2, t2, t2, y);
    bj_lfop(1, t2, t2, t2);
    bj_lfop(0, t6, x, t4);
    bj_lfop(1, z, z, t1);
    bj_lfop(3, z, z, 0);
    bj_lfop(2, z, z, t0);
    bj_lfop(2, z, z, t3);
    bj_lfop(3, x, t2, 0);
    bj_lfop(2, x, x, t5);
    bj_lfop(2, x, x, t6);
    bj_lfop(2, x, x, t6);
    bj_lfop(2, t6, t6, x);
    bj_lfop(0, t6, t2, t6);
    bj_lfop(0, t5, y, t5);
    bj_lfop(1, t5, t5, t5);
    bj_lfop(2, y, t6, t5);
    bj_rend(448);
    return f;
}

// The chain: d = (a_x, a_y, 1), counter 0, then for bit i = 126 .. 0 of
// x^2 one doubling and, where the bit is set, one mixed addition of a, then
// one reduction of the lazy X, Y, Z.
fn bj_gen_rx2() -> u64 {
    let f = bj_rbegin(64);
    bj_copy(0, BJ_PK, 12);
    bj_copy(2 * BJ_E1, BJ_AK + S_ONE * BJ_E1, 6);
    bj_ld(BJ_RDX, BJ_RSP, BJ_SD);
    bj_alu(BJ_XOR, BJ_RAX, BJ_RAX);
    bj_st(BJ_RDX, 3 * BJ_E1, BJ_RAX);
    let i = 127;
    while i > 0 fuel 127 {
        i = i - 1;
        bj_c3(bj_r_jdbl, 0, 0, 0);
        let bit = 0;
        if i >= 64 {
            bit = (G1_X2H >> (i - 64)) & 1;
        } else {
            bit = (G1_X2L >> i) & 1;
        }
        if bit == 1 {
            bj_c3(bj_r_jmadd, 0, BJ_PK, 0);
        }
    }
    // X, Y, Z below 2p: reduce
    let c = 0;
    while c < 3 fuel 3 {
        bj_ld(BJ_RSI, BJ_RSP, BJ_SD);
        bj_tload(BJ_RSI, c * BJ_E1);
        bj_condsub();
        bj_tstore(0, BJ_SD, c * BJ_E1);
        c = c + 1;
    }
    bj_rend(64);
    return f;
}

// ---- Miller loop steps with the line at P (ml_dbl, ml_add) ----

// The line's P scaling: c1 *= xP, c3 *= yP (c1, c3 at 2 and 8 slots past
// the line at argument 1; P affine at argument k).
fn bj_mlscale(k: u64) -> u64 {
    let c1 = BJ_PK + 2 * BJ_E1;
    let c3 = BJ_PK + 8 * BJ_E1;
    bj_c3(bj_r_mul, c1, c1, BJ_PK * k);
    bj_c3(bj_r_mul, c1 + BJ_E1, c1 + BJ_E1, BJ_PK * k);
    bj_c3(bj_r_mul, c3, c3, BJ_PK * k + BJ_E1);
    bj_c3(bj_r_mul, c3 + BJ_E1, c3 + BJ_E1, BJ_PK * k + BJ_E1);
    return 0;
}

// Doubling step as ml_dbl (ml_dbl_u, then the P scaling) on T at rdi
// (X, Y, Z over Fp2) with the line into rsi and P at rbx: A = X^2,
// B = Y^2, C = B^2, D = 2((X + B)^2 - A - C), E = 3A, ZZ = Z^2,
// Z3 = 2 Y Z; c0 = E X - 2B, c1 = -E ZZ, c3 = Z3 ZZ; X3 = E^2 - 2D,
// Y3 = E (D - X3) - 8C.
fn bj_gen_rmldbl() -> u64 {
    let f = bj_rbegin(1088);
    let e2 = BJ_E2;
    let x = 0;
    let y = e2;
    let z = 2 * e2;
    let l0 = BJ_PK;
    let l1 = BJ_PK + 2 * BJ_E1;
    let l3 = BJ_PK + 8 * BJ_E1;
    let zero = BJ_AK + S_ZERO2 * BJ_E1;
    let t0 = bj_tt(e2, 0);
    let t1 = bj_tt(e2, 1);
    let t2 = bj_tt(e2, 2);
    let t3 = bj_tt(e2, 3);
    let t4 = bj_tt(e2, 4);
    let t5 = bj_tt(e2, 5);
    let t6 = bj_tt(e2, 6);
    let t7 = bj_tt(e2, 7);
    let t8 = bj_tt(e2, 8);
    let t9 = bj_tt(e2, 9);
    bj_fop(2, 3, t0, x, 0);
    bj_fop(2, 3, t1, y, 0);
    bj_fop(2, 3, t2, t1, 0);
    bj_fop(2, 1, t3, x, t1);
    bj_fop(2, 3, t3, t3, 0);
    bj_fop(2, 2, t3, t3, t0);
    bj_fop(2, 2, t3, t3, t2);
    bj_fop(2, 1, t3, t3, t3);
    bj_fop(2, 1, t4, t0, t0);
    bj_fop(2, 1, t4, t4, t0);
    bj_fop(2, 3, t5, z, 0);
    bj_fop(2, 0, t6, y, z);
    bj_fop(2, 1, t6, t6, t6);
    bj_fop(2, 0, t7, t4, x);
    bj_fop(2, 2, t7, t7, t1);
    bj_fop(2, 2, l0, t7, t1);
    bj_fop(2, 0, t8, t4, t5);
    bj_fop(2, 2, l1, zero, t8);
    bj_fop(2, 0, l3, t6, t5);
    bj_fop(2, 3, t8, t4, 0);
    bj_fop(2, 2, t8, t8, t3);
    bj_fop(2, 2, x, t8, t3);
    bj_fop(2, 2, t9, t3, x);
    bj_fop(2, 0, t9, t4, t9);
    bj_fop(2, 1, t2, t2, t2);
    bj_fop(2, 1, t2, t2, t2);
    bj_fop(2, 1, t2, t2, t2);
    bj_fop(2, 2, y, t9, t2);
    bj_copy(z, t6, 12);
    bj_mlscale(2);
    bj_rend(1088);
    return f;
}

// Mixed addition step as ml_add (ml_add_u, then the P scaling): T at rdi
// += Q (affine Fp2, at rbx) with the line into rsi and P at rcx.
fn bj_gen_rmladd() -> u64 {
    let f = bj_rbegin(1088);
    let e2 = BJ_E2;
    let x = 0;
    let y = e2;
    let z = 2 * e2;
    let qx = 2 * BJ_PK;
    let qy = 2 * BJ_PK + e2;
    let l0 = BJ_PK;
    let l1 = BJ_PK + 2 * BJ_E1;
    let l3 = BJ_PK + 8 * BJ_E1;
    let zero = BJ_AK + S_ZERO2 * BJ_E1;
    let t0 = bj_tt(e2, 0);
    let t1 = bj_tt(e2, 1);
    let t2 = bj_tt(e2, 2);
    let t3 = bj_tt(e2, 3);
    let t4 = bj_tt(e2, 4);
    let t5 = bj_tt(e2, 5);
    let t6 = bj_tt(e2, 6);
    let t7 = bj_tt(e2, 7);
    let t8 = bj_tt(e2, 8);
    let t9 = bj_tt(e2, 9);
    bj_fop(2, 3, t0, z, 0);
    bj_fop(2, 0, t1, qx, t0);
    bj_fop(2, 0, t2, qy, z);
    bj_fop(2, 0, t2, t2, t0);
    bj_fop(2, 2, t3, t1, x);
    bj_fop(2, 2, t4, t2, y);
    bj_fop(2, 3, t5, t3, 0);
    bj_fop(2, 0, t6, t3, t5);
    bj_fop(2, 0, t7, x, t5);
    bj_fop(2, 0, t8, y, t6);
    bj_fop(2, 3, x, t4, 0);
    bj_fop(2, 2, x, x, t6);
    bj_fop(2, 2, x, x, t7);
    bj_fop(2, 2, x, x, t7);
    bj_fop(2, 2, t9, t7, x);
    bj_fop(2, 0, t9, t4, t9);
    bj_fop(2, 2, y, t9, t8);
    bj_fop(2, 0, z, z, t3);
    bj_fop(2, 0, t9, t4, qx);
    bj_fop(2, 0, t7, qy, z);
    bj_fop(2, 2, l0, t9, t7);
    bj_fop(2, 2, l1, zero, t4);
    bj_copy(l3, z, 12);
    bj_mlscale(3);
    bj_rend(1088);
    return f;
}

// An entry for call2 around routine r: push rbp; rdi = the address of slot
// rdi; rsi, rbx, rcx, rbp = the addresses of the slots in rsi's 16-bit
// fields 0, 1, 2, 3 (n of them); call r; pop rbp; ret.
fn bj_entry(n: u64, r: u64) -> u64 {
    let f = bj_code + bj_pos;
    bj_b(0x55);
    bj_movi(BJ_RAX, bj_fe);
    bj_imuli(BJ_RDI, BJ_RDI, BJ_E1);
    bj_alu(BJ_ADD, BJ_RDI, BJ_RAX);
    let k = 1;
    while k < n fuel 3 {
        let g = BJ_RBX;
        if k == 2 {
            g = BJ_RCX;
        }
        if k == 3 {
            g = BJ_RBP;
        }
        bj_mov(g, BJ_RSI);
        bj_shri(g, 16 * k);
        bj_immop(4, g, 0xffff);
        bj_imuli(g, g, BJ_E1);
        bj_alu(BJ_ADD, g, BJ_RAX);
        k = k + 1;
    }
    bj_immop(4, BJ_RSI, 0xffff);
    bj_imuli(BJ_RSI, BJ_RSI, BJ_E1);
    bj_alu(BJ_ADD, BJ_RSI, BJ_RAX);
    bj_call(r);
    bj_b(0x5d);
    bj_b(0xc3);
    return f;
}

// The world seam of the BLS JIT (tl0c/det.tl): the CPU's features, and the
// dispatchers into generated code that are not @trusted (the generated
// code is a function of its inputs; call2 hides it from the call graph).
world bls_jit { env: bj_cpuid7_ebx; jit: g1_mul_x2_jac, ml_dbl, ml_add, g2_mul_absx_jac, h2c_mul_jac; }

// bj_code's BJ_PAGE bytes become read+exec (prot 5) or read+write (3).
@trusted("mprotect(2) of bj_code, the BJ_PAGE-byte page bj_init mapped with rt_mmap")
fn bj_prot(prot: u64) -> u64 {
    mprotect(bj_code, BJ_PAGE, prot);
    return 0;
}

// cpuid leaf 7's ebx (0 when the CPU has no leaf 7), through a probe
// written at the page start: f(leaf, out) stores eax ebx ecx edx at out.
fn bj_cpuid7_ebx() -> u64 {
    // wasm has no cpuid (and no JIT): no features, the portable path
    if TL_WASM != 0 {
        return 0;
    }
    let p = bufaddr(bj_cpu);
    bj_pos = 0;
    // push rbx; mov eax, edi; xor ecx, ecx; cpuid; mov [rsi], eax;
    // mov [rsi + 4], ebx; mov [rsi + 8], ecx; mov [rsi + 12], edx;
    // pop rbx; ret
    bj_b(0x53);
    bj_b(0x89);
    bj_b(0xf8);
    bj_b(0x31);
    bj_b(0xc9);
    bj_b(0x0f);
    bj_b(0xa2);
    bj_b(0x89);
    bj_b(0x06);
    bj_b(0x89);
    bj_b(0x5e);
    bj_b(0x04);
    bj_b(0x89);
    bj_b(0x4e);
    bj_b(0x08);
    bj_b(0x89);
    bj_b(0x56);
    bj_b(0x0c);
    bj_b(0x5b);
    bj_b(0xc3);
    bj_prot(5);
    rt_call2(bj_code, 0, p);
    let r = 0;
    if bj_cpu[0] >= 7 || bj_cpu[1] != 0 {
        rt_call2(bj_code, 7, p);
        r = bj_cpu[4] | (bj_cpu[5] << 8) | (bj_cpu[6] << 16) | (bj_cpu[7] << 24);
    }
    bj_prot(3);
    return r;
}

// Names the page's routines and entries in the perf map (jit_map.tl).
var bj_jm_names: [u8; 956] = "bls_ibatch bls_mul bls_sqr bls_mul2 bls_mull bls_sqrl bls_red bls_add bls_sub bls_addnr bls_fp2add bls_fp2sub bls_fp2mul bls_fp2sqr bls_fp2xi bls_fp6add bls_fp6sub bls_fp6v bls_fp6mul bls_fp6m01 bls_fp6m1 bls_fp12mul bls_fp12sqr bls_cpair0 bls_cpair1 bls_add2z bls_sub2z bls_cycsqr bls_mulline bls_g1add bls_g1dbl bls_g2add bls_g2dbl bls_inv bls_sqrt bls_pm34 bls_jdbl bls_jmadd bls_x2 bls_mldbl bls_mladd bls_mul_entry bls_sqr_entry bls_mul2_entry bls_add_entry bls_sub_entry bls_addnr_entry bls_fp2mul_entry bls_fp2sqr_entry bls_fp6mul_entry bls_fp12mul_entry bls_fp12sqr_entry bls_cycsqr_entry bls_mulline_entry bls_g1add_entry bls_g1dbl_entry bls_g2add_entry bls_g2dbl_entry bls_inv_entry bls_sqrt_entry bls_pm34_entry bls_x2_entry bls_mldbl_entry bls_mladd_entry bls_j2dbl bls_j2madd bls_xq bls_xq_entry bls_hjdbl1 bls_hjdbl2 bls_hjadd1 bls_hjadd2 bls_hmul1 bls_hmul2 bls_hmul1_entry bls_hmul2_entry bls_lk1 bls_lk2 bls_lk1_entry bls_lk2_entry";

fn bj_jm() -> u64 {
    jm_mark(bj_r_ibatch);
    jm_mark(bj_r_mul);
    jm_mark(bj_r_sqr);
    jm_mark(bj_r_mul2);
    jm_mark(bj_r_mull);
    jm_mark(bj_r_sqrl);
    jm_mark(bj_r_red);
    jm_mark(bj_r_add);
    jm_mark(bj_r_sub);
    jm_mark(bj_r_addnr);
    jm_mark(bj_r_fp2add);
    jm_mark(bj_r_fp2sub);
    jm_mark(bj_r_fp2mul);
    jm_mark(bj_r_fp2sqr);
    jm_mark(bj_r_fp2xi);
    jm_mark(bj_r_fp6add);
    jm_mark(bj_r_fp6sub);
    jm_mark(bj_r_fp6v);
    jm_mark(bj_r_fp6mul);
    jm_mark(bj_r_fp6m01);
    jm_mark(bj_r_fp6m1);
    jm_mark(bj_r_fp12mul);
    jm_mark(bj_r_fp12sqr);
    jm_mark(bj_r_cpair0);
    jm_mark(bj_r_cpair1);
    jm_mark(bj_r_add2z);
    jm_mark(bj_r_sub2z);
    jm_mark(bj_r_cycsqr);
    jm_mark(bj_r_mulline);
    jm_mark(bj_r_g1add);
    jm_mark(bj_r_g1dbl);
    jm_mark(bj_r_g2add);
    jm_mark(bj_r_g2dbl);
    jm_mark(bj_r_inv);
    jm_mark(bj_r_sqrt);
    jm_mark(bj_r_pm34);
    jm_mark(bj_r_jdbl);
    jm_mark(bj_r_jmadd);
    jm_mark(bj_r_x2);
    jm_mark(bj_r_mldbl);
    jm_mark(bj_r_mladd);
    jm_mark(wsub(bj_f_mul, bj_code));
    jm_mark(wsub(bj_f_sqr, bj_code));
    jm_mark(wsub(bj_f_mul2, bj_code));
    jm_mark(wsub(bj_f_add, bj_code));
    jm_mark(wsub(bj_f_sub, bj_code));
    jm_mark(wsub(bj_f_addnr, bj_code));
    jm_mark(wsub(bj_f_fp2mul, bj_code));
    jm_mark(wsub(bj_f_fp2sqr, bj_code));
    jm_mark(wsub(bj_f_fp6mul, bj_code));
    jm_mark(wsub(bj_f_fp12mul, bj_code));
    jm_mark(wsub(bj_f_fp12sqr, bj_code));
    jm_mark(wsub(bj_f_cycsqr, bj_code));
    jm_mark(wsub(bj_f_mulline, bj_code));
    jm_mark(wsub(bj_f_g1add, bj_code));
    jm_mark(wsub(bj_f_g1dbl, bj_code));
    jm_mark(wsub(bj_f_g2add, bj_code));
    jm_mark(wsub(bj_f_g2dbl, bj_code));
    jm_mark(wsub(bj_f_inv, bj_code));
    jm_mark(wsub(bj_f_sqrt, bj_code));
    jm_mark(wsub(bj_f_pm34, bj_code));
    jm_mark(wsub(bj_f_x2, bj_code));
    jm_mark(wsub(bj_f_mldbl, bj_code));
    jm_mark(wsub(bj_f_mladd, bj_code));
    jm_mark(bj_r_j2dbl);
    jm_mark(bj_r_j2madd);
    jm_mark(bj_r_xq);
    jm_mark(wsub(bj_f_xq, bj_code));
    jm_mark(bj_r_hjdbl1);
    jm_mark(bj_r_hjdbl2);
    jm_mark(bj_r_hjadd1);
    jm_mark(bj_r_hjadd2);
    jm_mark(bj_r_hmul1);
    jm_mark(bj_r_hmul2);
    jm_mark(wsub(bj_f_hmul1, bj_code));
    jm_mark(wsub(bj_f_hmul2, bj_code));
    jm_mark(bj_r_lk1);
    jm_mark(bj_r_lk2);
    jm_mark(wsub(bj_f_lk1, bj_code));
    jm_mark(wsub(bj_f_lk2, bj_code));
    if bj_code >= 0x800000000000 || bj_pos > 0xffffffff {
        return 0;
    }
    return jm_page(bj_code, bj_pos, bufaddr(bj_jm_names));
}

// The address of the global array a names.
fn bj_addrof(a: u64) -> u64 {
    return a;
}

// Writes the page once when the CPU has BMI2 (leaf 7 ebx bit 8) and ADX
// (bit 19), then sets bj_on; returns bj_on.
@once fn bj_init() -> u64 {
    if bj_tried != 0 {
        return bj_on;
    }
    bj_tried = 1;
    // fe's address (a global array's name passes its address).
    let fa = bj_addrof(fe);
    if fa >= 0x7fffffffff00 {
        return 0;
    }
    bj_fe = fa;
    bj_code = rt_mmap(BJ_PAGE);
    let b7 = bj_cpuid7_ebx();
    if ((b7 >> 8) & 1) == 0 || ((b7 >> 19) & 1) == 0 {
        return 0;
    }
    bj_pos = 0;
    bj_q64(BFP_P0);
    bj_q64(BFP_P1);
    bj_q64(BFP_P2);
    bj_q64(BFP_P3);
    bj_q64(BFP_P4);
    bj_q64(BFP_P5);
    bj_q64(0);
    bj_q64(BFP_N0);
    bj_r_mul = bj_gen_rmul(1, 0);
    bj_r_sqr = bj_gen_rmul(1, 1);
    bj_r_mul2 = bj_gen_rmul(2, 0);
    bj_r_mull = bj_gen_rmull(0);
    bj_r_sqrl = bj_gen_rmull(1);
    bj_r_red = bj_gen_rred();
    bj_r_add = bj_gen_raddsub(0, 1);
    bj_r_sub = bj_gen_raddsub(1, 1);
    bj_r_addnr = bj_gen_raddsub(2, 1);
    bj_r_fp2add = bj_gen_raddsub(0, 2);
    bj_r_fp2sub = bj_gen_raddsub(1, 2);
    bj_r_fp2mul = bj_gen_rfp2mul();
    bj_r_fp2sqr = bj_gen_rfp2sqr();
    bj_r_fp2xi = bj_gen_rfp2xi();
    bj_r_fp6add = bj_gen_rfp6lin(bj_r_fp2add);
    bj_r_fp6sub = bj_gen_rfp6lin(bj_r_fp2sub);
    bj_r_fp6v = bj_gen_rfp6v();
    bj_r_fp6mul = bj_gen_rfp6mul(0);
    bj_r_fp6m01 = bj_gen_rfp6mul(1);
    bj_r_fp6m1 = bj_gen_rfp6mul(2);
    bj_r_fp12mul = bj_gen_rfp12mul();
    bj_r_fp12sqr = bj_gen_rfp12sqr();
    bj_r_cpair0 = bj_gen_rcpair(0);
    bj_r_cpair1 = bj_gen_rcpair(1);
    bj_r_add2z = bj_gen_r2z(0);
    bj_r_sub2z = bj_gen_r2z(1);
    bj_r_cycsqr = bj_gen_rcycsqr();
    bj_r_mulline = bj_gen_rmulline();
    bj_r_g1add = bj_gen_rpadd(1);
    bj_r_g1dbl = bj_gen_rpdbl(1);
    bj_r_g2add = bj_gen_rpadd(2);
    bj_r_g2dbl = bj_gen_rpdbl(2);
    bj_r_inv = bj_gen_rinv();
    bj_setex(1);
    bj_r_sqrt = bj_gen_rpow();
    bj_setex(2);
    bj_r_pm34 = bj_gen_rpow();
    bj_r_jdbl = bj_gen_rjdbl();
    bj_r_jmadd = bj_gen_rjmadd();
    bj_r_x2 = bj_gen_rx2();
    bj_r_mldbl = bj_gen_rmldbl();
    bj_r_mladd = bj_gen_rmladd();
    bj_f_mul = bj_entry(2, bj_r_mul);
    bj_f_sqr = bj_entry(1, bj_r_sqr);
    bj_f_mul2 = bj_entry(4, bj_r_mul2);
    bj_f_add = bj_entry(2, bj_r_add);
    bj_f_sub = bj_entry(2, bj_r_sub);
    bj_f_addnr = bj_entry(2, bj_r_addnr);
    bj_f_fp2mul = bj_entry(2, bj_r_fp2mul);
    bj_f_fp2sqr = bj_entry(1, bj_r_fp2sqr);
    bj_f_fp6mul = bj_entry(2, bj_r_fp6mul);
    bj_f_fp12mul = bj_entry(2, bj_r_fp12mul);
    bj_f_fp12sqr = bj_entry(1, bj_r_fp12sqr);
    bj_f_cycsqr = bj_entry(1, bj_r_cycsqr);
    bj_f_mulline = bj_entry(2, bj_r_mulline);
    bj_f_g1add = bj_entry(2, bj_r_g1add);
    bj_f_g1dbl = bj_entry(1, bj_r_g1dbl);
    bj_f_g2add = bj_entry(2, bj_r_g2add);
    bj_f_g2dbl = bj_entry(1, bj_r_g2dbl);
    bj_f_inv = bj_entry(1, bj_r_inv);
    bj_f_sqrt = bj_entry(1, bj_r_sqrt);
    bj_f_pm34 = bj_entry(1, bj_r_pm34);
    bj_f_x2 = bj_entry(1, bj_r_x2);
    bj_f_mldbl = bj_entry(2, bj_r_mldbl);
    bj_f_mladd = bj_entry(3, bj_r_mladd);
    bj_gen_g2sg();
    bj_init_h2c();
    bj_gen_sm();
    if bj_pos > BJ_PAGE {
        exit(91);
    }
    if jm_on() == 1 {
        bj_jm();
    }
    bj_prot(5);
    bj_on = 1;
    return 1;
}

// ---- the dispatching slot functions (their tl0 bodies: the ct_*_tl in
// bls12381_fpmul.tl and bls12381_tower.tl) ----

// ct-public: d a b
@slots(fe, d, a, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < NSLOT && a < NSLOT && b < NSLOT)
fn ct_fp_mul(d: u64, a: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_mul, d, a | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp_mul_tl(d, a, b);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < NSLOT && a < NSLOT)
fn ct_fp_sqr(d: u64, a: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_sqr, d, a);
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp_sqr_tl(d, a);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a b c e
@slots(fe, d, a, b, c, e)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < NSLOT && a < NSLOT && b < NSLOT && c < NSLOT && e < NSLOT)
fn ct_fp_mul2(d: u64, a: u64, b: u64, c: u64, e: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_mul2, d, a | (b << 16) | (c << 32) | (e << 48));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp_mul2_tl(d, a, b, c, e);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < NSLOT && a < NSLOT && b < NSLOT)
fn ct_fp_add(d: u64, a: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_add, d, a | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp_add_tl(d, a, b);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < NSLOT && a < NSLOT && b < NSLOT)
fn ct_fp_sub(d: u64, a: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_sub, d, a | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp_sub_tl(d, a, b);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < NSLOT && a < NSLOT && b < NSLOT)
fn ct_fp_addnr(d: u64, a: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_addnr, d, a | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp_addnr_tl(d, a, b);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn ct_fp2_mul(d: u64, a: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_fp2mul, d, a | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp2_mul_tl(d, a, b);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS2 && a < BFP_NS2)
fn ct_fp2_sqr(d: u64, a: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_fp2sqr, d, a);
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp2_sqr_tl(d, a);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS6 && a < BFP_NS6 && b < BFP_NS6)
fn ct_fp6_mul(d: u64, a: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_fp6mul, d, a | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp6_mul_tl(d, a, b);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS12 && a < BFP_NS12 && b < BFP_NS12)
fn ct_fp12_mul(d: u64, a: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_fp12mul, d, a | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp12_mul_tl(d, a, b);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS12 && a < BFP_NS12)
fn ct_fp12_sqr(d: u64, a: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_fp12sqr, d, a);
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp12_sqr_tl(d, a);
        j = j + 1;
    }
    return 0;
}

// The pairing's cyclotomic squaring and Miller line product
// (bls12381_pairing.tl's bp_cyc_sqr_tl, bp_fp12_mul_line_tl).
@slots(fe, d, a)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS12 && a < BFP_NS12)
fn bp_cyc_sqr(d: u64, a: u64) -> u64 {
    if bj_on == 1 {
        call2(bj_f_cycsqr, d, a);
        return 0;
    }
    return bp_cyc_sqr_tl(d, a);
}

@slots(fe, f, l)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(f < BFP_NS12 && l < BFP_NS12)
fn bp_fp12_mul_line(f: u64, l: u64) -> u64 {
    if bj_on == 1 {
        call2(bj_f_mulline, f, l);
        return 0;
    }
    return bp_fp12_mul_line_tl(f, l);
}

// ct-public: d p q
@slots(fe, d, p, q)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS3 && p < BFP_NS3 && q < BFP_NS3)
fn ct_g1_add(d: u64, p: u64, q: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_g1add, d, p | (q << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_g1_add_tl(d, p, q);
        j = j + 1;
    }
    return 0;
}

// ct-public: d p
@slots(fe, d, p)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS3 && p < BFP_NS3)
fn ct_g1_dbl(d: u64, p: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_g1dbl, d, p);
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_g1_dbl_tl(d, p);
        j = j + 1;
    }
    return 0;
}

// ct-public: d p q
@slots(fe, d, p, q)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS6 && p < BFP_NS6 && q < BFP_NS6)
fn ct_g2_add(d: u64, p: u64, q: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_g2add, d, p | (q << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_g2_add_tl(d, p, q);
        j = j + 1;
    }
    return 0;
}

// ct-public: d p
@slots(fe, d, p)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS6 && p < BFP_NS6)
fn ct_g2_dbl(d: u64, p: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_g2dbl, d, p);
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_g2_dbl_tl(d, p);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fp_inv(d: u64, a: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        rt_call2(bj_f_inv, d, a);
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp_inv_tl(d, a);
        j = j + 1;
    }
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fp_sqrt_cand(d: u64, a: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        rt_call2(bj_f_sqrt, d, a);
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_fp_sqrt_cand_tl(d, a);
        j = j + 1;
    }
    return 0;
}

// fp_pow_pub (bls12381_fp.tl's fp_pow_pub_tl) for the three exponents with
// generated chains: p - 2, (p + 1) / 4 and (p - 3) / 4.
@slots(fe, d, a, e)
@pre(d < NSLOT && a < NSLOT && e < NSLOT)
fn fp_pow_pub(d: u64, a: u64, e: u64) -> u64 {
    if bj_on == 1 {
        if e == K_PM2 {
            rt_call2(bj_f_inv, d, a);
            return 0;
        }
        if e == K_SQ {
            rt_call2(bj_f_sqrt, d, a);
            return 0;
        }
        if e == S_PM34 {
            rt_call2(bj_f_pm34, d, a);
            return 0;
        }
    }
    return fp_pow_pub_tl(d, a, e);
}


// d..d+2 = x^2 a in Jacobian coordinates (X, Y, Z) for the affine G1 point
// a, by one double-and-add chain over x^2 (128 bits) adding a in mixed
// form; returns 0 when an addition met acc = +-a (x_a Z^2 == X), else 1.
// Temps t..t+6 for the tl0 body. Public inputs.
@slots(fe, d, a, t)
@pre(d < BFP_NS4 && a < BFP_NS3 && t < BFP_NS7)
fn g1_mul_x2_jac(d: u64, a: u64, t: u64) -> u64 {
    if bj_on == 1 {
        rt_call2(bj_f_x2, d, a);
        return fe[(d + 3) * NL] == 0;
    }
    return g1_mul_x2_jac_tl(d, a, t);
}


// The Miller loop's steps with the line at P (bls12381_pairing.tl's
// ml_dbl_tl, ml_add_tl).
@slots(fe, t, l, p)
@pre(t < BFP_NS6 && l < BFP_NS12 && p < BFP_NS2)
fn ml_dbl(t: u64, l: u64, p: u64) -> u64 {
    if bj_on == 1 {
        rt_call2(bj_f_mldbl, t, l | (p << 16));
        return 0;
    }
    return ml_dbl_tl(t, l, p);
}

@slots(fe, t, l, q, p)
@pre(t < BFP_NS6 && l < BFP_NS12 && q < BFP_NS4 && p < BFP_NS2)
fn ml_add(t: u64, l: u64, q: u64, p: u64) -> u64 {
    if bj_on == 1 {
        rt_call2(bj_f_mladd, t, l | (q << 16) | (p << 32));
        return 0;
    }
    return ml_add_tl(t, l, q, p);
}



// ---- |x| a on G2 in Jacobian coordinates (the G2 subgroup check's chain) ----

var bj_r_j2dbl: u64;
var bj_r_j2madd: u64;
var bj_r_xq: u64;
var bj_f_xq: u64;

// Doubling dbl-2009-l (2M + 5S) over Fp2 in place on the state at rdi (X,
// Y, Z), as g2_mul_absx_jac_tl.
fn bj_gen_rj2dbl() -> u64 {
    let f = bj_rbegin(704);
    let e = BJ_E2;
    let x = 0;
    let y = e;
    let z = 2 * e;
    let t0 = bj_tt(e, 0);
    let t1 = bj_tt(e, 1);
    let t2 = bj_tt(e, 2);
    let t3 = bj_tt(e, 3);
    let t4 = bj_tt(e, 4);
    let t5 = bj_tt(e, 5);
    bj_fop(2, 0, t5, y, z);
    bj_fop(2, 1, z, t5, t5);
    bj_fop(2, 3, t0, x, 0);
    bj_fop(2, 3, t1, y, 0);
    bj_fop(2, 3, t2, t1, 0);
    bj_fop(2, 1, t3, x, t1);
    bj_fop(2, 3, t3, t3, 0);
    bj_fop(2, 2, t3, t3, t0);
    bj_fop(2, 2, t3, t3, t2);
    bj_fop(2, 1, t3, t3, t3);
    bj_fop(2, 1, t4, t0, t0);
    bj_fop(2, 1, t4, t4, t0);
    bj_fop(2, 3, t5, t4, 0);
    bj_fop(2, 2, x, t5, t3);
    bj_fop(2, 2, x, x, t3);
    bj_fop(2, 2, t3, t3, x);
    bj_fop(2, 0, y, t4, t3);
    bj_fop(2, 1, t2, t2, t2);
    bj_fop(2, 1, t2, t2, t2);
    bj_fop(2, 1, t2, t2, t2);
    bj_fop(2, 2, y, y, t2);
    bj_rend(704);
    return f;
}

// Mixed addition madd-2007-bl (7M + 4S) over Fp2 of the affine point at
// rsi to the state at rdi (X, Y, Z, then a counter word at 6 slots), as
// g2_mul_absx_jac_tl: the counter counts the additions that met
// x_a Z^2 == X (the exceptional case).
fn bj_gen_rj2madd() -> u64 {
    let f = bj_rbegin(768);
    let e = BJ_E2;
    let x = 0;
    let y = e;
    let z = 2 * e;
    let ax = BJ_PK;
    let ay = BJ_PK + e;
    let t0 = bj_tt(e, 0);
    let t1 = bj_tt(e, 1);
    let t2 = bj_tt(e, 2);
    let t3 = bj_tt(e, 3);
    let t4 = bj_tt(e, 4);
    let t5 = bj_tt(e, 5);
    let t6 = bj_tt(e, 6);
    bj_fop(2, 3, t0, z, 0);
    bj_fop(2, 0, t1, ax, t0);
    bj_fop(2, 0, t2, ay, z);
    bj_fop(2, 0, t2, t2, t0);
    bj_fop(2, 2, t1, t1, x);
    // counter += (t1 == 0), t1's 12 words at the frame temp
    bj_ld(BJ_RAX, BJ_RSP, BJ_ST + e);
    let i = 1;
    while i < 12 fuel 11 {
        bj_alum(BJ_OR, BJ_RAX, BJ_RSP, BJ_ST + e + 8 * i);
        i = i + 1;
    }
    bj_neg(BJ_RAX);
    bj_alu(BJ_SBB, BJ_RAX, BJ_RAX);
    bj_ld(BJ_RDX, BJ_RSP, BJ_SD);
    bj_ld(BJ_RCX, BJ_RDX, 3 * e);
    bj_immop(0, BJ_RCX, 1);
    bj_alu(BJ_ADD, BJ_RCX, BJ_RAX);
    bj_st(BJ_RDX, 3 * e, BJ_RCX);
    bj_fop(2, 3, t3, t1, 0);
    bj_fop(2, 1, t4, t3, t3);
    bj_fop(2, 1, t4, t4, t4);
    bj_fop(2, 0, t5, t1, t4);
    bj_fop(2, 2, t2, t2, y);
    bj_fop(2, 1, t2, t2, t2);
    bj_fop(2, 0, t6, x, t4);
    bj_fop(2, 1, z, z, t1);
    bj_fop(2, 3, z, z, 0);
    bj_fop(2, 2, z, z, t0);
    bj_fop(2, 2, z, z, t3);
    bj_fop(2, 3, x, t2, 0);
    bj_fop(2, 2, x, x, t5);
    bj_fop(2, 2, x, x, t6);
    bj_fop(2, 2, x, x, t6);
    bj_fop(2, 2, t6, t6, x);
    bj_fop(2, 0, t6, t2, t6);
    bj_fop(2, 0, t5, y, t5);
    bj_fop(2, 1, t5, t5, t5);
    bj_fop(2, 2, y, t6, t5);
    bj_rend(768);
    return f;
}

// The chain: d = (a_x, a_y, 1), counter 0, then for bit i = 62 .. 0 of |x|
// one doubling and, where the bit is set, one mixed addition of a.
fn bj_gen_rxq() -> u64 {
    let f = bj_rbegin(64);
    bj_copy(0, BJ_PK, 24);
    bj_copy(2 * BJ_E2, BJ_AK + S_ONE2 * BJ_E1, 12);
    bj_ld(BJ_RDX, BJ_RSP, BJ_SD);
    bj_alu(BJ_XOR, BJ_RAX, BJ_RAX);
    bj_st(BJ_RDX, 3 * BJ_E2, BJ_RAX);
    let i = 63;
    while i > 0 fuel 63 {
        i = i - 1;
        bj_c3(bj_r_j2dbl, 0, 0, 0);
        if ((BLS_ABSX >> i) & 1) == 1 {
            bj_c3(bj_r_j2madd, 0, BJ_PK, 0);
        }
    }
    bj_rend(64);
    return f;
}

// This section's routines and entry (bj_init).
fn bj_gen_g2sg() -> u64 {
    bj_r_j2dbl = bj_gen_rj2dbl();
    bj_r_j2madd = bj_gen_rj2madd();
    bj_r_xq = bj_gen_rxq();
    bj_f_xq = bj_entry(1, bj_r_xq);
    return 0;
}

// d..d+5 = |x| a in Jacobian coordinates (X, Y, Z over Fp2) for the affine
// G2 point a, by one double-and-add chain over |x| (64 bits) adding a in
// mixed form; returns 0 when an addition met acc = +-a (x_a Z^2 == X), else
// 1. Temps t..t+13 for the tl0 body; slot d + 6 holds the kernel's counter.
// Public inputs.
@slots(fe, d, a, t)
@pre(d < BFP_NS7 && a < BFP_NS6 && t < BFP_NS14)
fn g2_mul_absx_jac(d: u64, a: u64, t: u64) -> u64 {
    if bj_on == 1 {
        rt_call2(bj_f_xq, d, a);
        return fe[(d + 6) * NL] == 0;
    }
    return g2_mul_absx_jac_tl(d, a, t);
}

// ---- hash to curve: the cofactor clearing chains (bls12381_h2c.tl's
// h2c_mul_jac_tl, h2c_jdbl_tl, h2c_jadd_tl) ----

var bj_r_hjdbl1: u64;
var bj_r_hjdbl2: u64;
var bj_r_hjadd1: u64;
var bj_r_hjadd2: u64;
var bj_r_hmul1: u64;
var bj_r_hmul2: u64;
var bj_f_hmul1: u64;
var bj_f_hmul2: u64;

// Doubling dbl-2009-l in place on the Jacobian state at rdi over Fp2 (lvl
// 2), as h2c_jdbl_tl (bj_gen_rhjdbl1 is the one over Fp).
fn bj_gen_rhjdbl(lvl: u64) -> u64 {
    let e = BJ_E1 * lvl;
    let fr = 64 + 6 * e;
    let f = bj_rbegin(fr);
    let x = 0;
    let y = e;
    let z = 2 * e;
    let t0 = bj_tt(e, 0);
    let t1 = bj_tt(e, 1);
    let t2 = bj_tt(e, 2);
    let t3 = bj_tt(e, 3);
    let t4 = bj_tt(e, 4);
    let t5 = bj_tt(e, 5);
    bj_fop(lvl, 0, t5, y, z);
    bj_fop(lvl, 1, z, t5, t5);
    bj_fop(lvl, 3, t0, x, 0);
    bj_fop(lvl, 3, t1, y, 0);
    bj_fop(lvl, 3, t2, t1, 0);
    bj_fop(lvl, 1, t3, x, t1);
    bj_fop(lvl, 3, t3, t3, 0);
    bj_fop(lvl, 2, t3, t3, t0);
    bj_fop(lvl, 2, t3, t3, t2);
    bj_fop(lvl, 1, t3, t3, t3);
    bj_fop(lvl, 1, t4, t0, t0);
    bj_fop(lvl, 1, t4, t4, t0);
    bj_fop(lvl, 3, t5, t4, 0);
    bj_fop(lvl, 2, x, t5, t3);
    bj_fop(lvl, 2, x, x, t3);
    bj_fop(lvl, 2, t3, t3, x);
    bj_fop(lvl, 0, y, t4, t3);
    bj_fop(lvl, 1, t2, t2, t2);
    bj_fop(lvl, 1, t2, t2, t2);
    bj_fop(lvl, 1, t2, t2, t2);
    bj_fop(lvl, 2, y, y, t2);
    bj_rend(fr);
    return f;
}

// Doubling in place on the Jacobian state at rdi over Fp, as h2c_jdbl_tl
// (lvl 1): dbl-2009-l with D = 4 X Y^2 and both outputs as one double
// product each, X3 = E^2 + (-8) M, Y3 = E (4M - X3) + (-8) C (M = X B,
// -8 at H_K8N).
fn bj_gen_rhjdbl1() -> u64 {
    let e = BJ_E1;
    let fr = 64 + 6 * e;
    let f = bj_rbegin(fr);
    let x = 0;
    let y = e;
    let z = 2 * e;
    let t0 = bj_tt(e, 0);
    let t1 = bj_tt(e, 1);
    let t2 = bj_tt(e, 2);
    let t3 = bj_tt(e, 3);
    let t4 = bj_tt(e, 4);
    let t5 = bj_tt(e, 5);
    bj_fop(1, 0, t0, y, z);
    bj_fop(1, 1, z, t0, t0);
    bj_fop(1, 3, t1, x, 0);
    bj_fop(1, 3, t2, y, 0);
    bj_fop(1, 3, t3, t2, 0);
    bj_fop(1, 0, t4, x, t2);
    bj_fop(1, 1, t5, t1, t1);
    bj_fop(1, 1, t5, t5, t1);
    bj_movi(BJ_RCX, bj_fe + H_K8N * BJ_E1);
    bj_mont(2, BJ_RSP, BJ_ST + 5 * e, BJ_RSP, BJ_ST + 5 * e, BJ_RSP, BJ_ST + 4 * e, BJ_RCX, 0);
    bj_ostore(x);
    bj_fop(1, 1, t4, t4, t4);
    bj_fop(1, 1, t4, t4, t4);
    bj_fop(1, 2, t4, t4, x);
    bj_movi(BJ_RCX, bj_fe + H_K8N * BJ_E1);
    bj_mont(2, BJ_RSP, BJ_ST + 5 * e, BJ_RSP, BJ_ST + 4 * e, BJ_RSP, BJ_ST + 3 * e, BJ_RCX, 0);
    bj_ostore(y);
    bj_rend(fr);
    return f;
}

// Addition add-2007-bl of the Jacobian point at rsi to the state at rdi
// (X, Y, Z, then the counter word at 3 elements) with Z2^2, Z2^3 at rbx, as
// h2c_jadd_tl: the counter counts the additions whose Z3 came out 0.
fn bj_gen_rhjadd(lvl: u64) -> u64 {
    let e = BJ_E1 * lvl;
    let fr = 64 + 8 * e;
    let f = bj_rbegin(fr);
    let x1 = 0;
    let y1 = e;
    let z1 = 2 * e;
    let x2 = BJ_PK;
    let y2 = BJ_PK + e;
    let z2 = BJ_PK + 2 * e;
    let zz2 = 2 * BJ_PK;
    let zzz2 = 2 * BJ_PK + e;
    let t0 = bj_tt(e, 0);
    let t1 = bj_tt(e, 1);
    let t2 = bj_tt(e, 2);
    let t3 = bj_tt(e, 3);
    let t4 = bj_tt(e, 4);
    let t5 = bj_tt(e, 5);
    let t6 = bj_tt(e, 6);
    let t7 = bj_tt(e, 7);
    bj_fop(lvl, 0, t0, x1, zz2);
    bj_fop(lvl, 3, t1, z1, 0);
    bj_fop(lvl, 0, t2, x2, t1);
    bj_fop(lvl, 0, t3, y1, zzz2);
    bj_fop(lvl, 0, t4, y2, z1);
    bj_fop(lvl, 0, t4, t4, t1);
    bj_fop(lvl, 2, t2, t2, t0);
    bj_fop(lvl, 2, t4, t4, t3);
    bj_fop(lvl, 1, t4, t4, t4);
    bj_fop(lvl, 1, t5, t2, t2);
    bj_fop(lvl, 3, t5, t5, 0);
    bj_fop(lvl, 0, t6, t2, t5);
    bj_fop(lvl, 0, t0, t0, t5);
    bj_fop(lvl, 0, t7, z1, z2);
    bj_fop(lvl, 0, t7, t7, t2);
    bj_fop(lvl, 1, z1, t7, t7);
    bj_fop(lvl, 3, t1, t4, 0);
    bj_fop(lvl, 2, t1, t1, t6);
    bj_fop(lvl, 2, t1, t1, t0);
    bj_fop(lvl, 2, x1, t1, t0);
    bj_fop(lvl, 2, t0, t0, x1);
    bj_fop(lvl, 0, t0, t4, t0);
    bj_fop(lvl, 0, t3, t3, t6);
    bj_fop(lvl, 1, t3, t3, t3);
    bj_fop(lvl, 2, y1, t0, t3);
    // counter += (Z3 == 0): rax = Z3's limbs or'ed, then 0 - (rax != 0)
    bj_ld(BJ_RDX, BJ_RSP, BJ_SD);
    bj_ld(BJ_RAX, BJ_RDX, z1);
    let i = 1;
    while i < 6 * lvl && i < 12 fuel 11 {
        bj_alum(BJ_OR, BJ_RAX, BJ_RDX, z1 + 8 * i);
        i = i + 1;
    }
    bj_neg(BJ_RAX);
    bj_alu(BJ_SBB, BJ_RAX, BJ_RAX);
    bj_ld(BJ_RCX, BJ_RDX, 3 * e);
    bj_immop(0, BJ_RCX, 1);
    bj_alu(BJ_ADD, BJ_RCX, BJ_RAX);
    bj_st(BJ_RDX, 3 * e, BJ_RCX);
    bj_rend(fr);
    return f;
}

// d (rdi) = k b (b at rsi, Jacobian) by one double-and-add chain from the
// top bit of the 64-bit k, the counter at 3 elements past d, as
// h2c_mul_jac_tl.
fn bj_gen_rhmul(lvl: u64, k: u64) -> u64 {
    let e = BJ_E1 * lvl;
    let fr = 64 + 2 * e;
    let f = bj_rbegin(fr);
    bj_copy(0, BJ_PK, 18 * lvl);
    bj_ld(BJ_RDX, BJ_RSP, BJ_SD);
    bj_alu(BJ_XOR, BJ_RAX, BJ_RAX);
    bj_st(BJ_RDX, 3 * e, BJ_RAX);
    let zz = bj_tt(e, 0);
    bj_fop(lvl, 3, zz, BJ_PK + 2 * e, 0);
    bj_fop(lvl, 0, bj_tt(e, 1), zz, BJ_PK + 2 * e);
    let dbl = bj_r_hjdbl1;
    let add = bj_r_hjadd1;
    if lvl == 2 {
        dbl = bj_r_hjdbl2;
        add = bj_r_hjadd2;
    }
    let i = 63;
    while i > 0 && ((k >> i) & 1) == 0 fuel 64 {
        i = i - 1;
    }
    while i > 0 fuel 64 {
        i = i - 1;
        bj_c3(dbl, 0, 0, 0);
        if ((k >> i) & 1) == 1 {
            bj_c3(add, 0, BJ_PK, zz);
        }
    }
    bj_rend(fr);
    return f;
}

// The chains of h2c_mul_jac: h_eff (G1, RFC 9380) and |x| (G2).
fn bj_init_h2c() -> u64 {
    bj_r_hjdbl1 = bj_gen_rhjdbl1();
    bj_r_hjdbl2 = bj_gen_rhjdbl(2);
    bj_r_hjadd1 = bj_gen_rhjadd(1);
    bj_r_hjadd2 = bj_gen_rhjadd(2);
    bj_r_hmul1 = bj_gen_rhmul(1, H_EFF_G1);
    bj_r_hmul2 = bj_gen_rhmul(2, BLS_ABSX);
    bj_f_hmul1 = bj_entry(1, bj_r_hmul1);
    bj_f_hmul2 = bj_entry(1, bj_r_hmul2);
    return 0;
}

// d = h_eff b on G1 (lvl 1; h_eff = 0xd201000000010001) or |x| b on G2
// (lvl 2), Jacobian, for the Jacobian point b (d must not alias b), the
// count of exceptional additions in limb 0 of slot d + 3 lvl; returns 1
// when there were none (bls12381_h2c.tl's h2c_mul_jac_tl). Public inputs.
@slots(fe, d, b)
@pre(lvl >= 1 && lvl <= 2 && d < BFP_NS7 && b < BFP_NS6)
fn h2c_mul_jac(lvl: u64, d: u64, b: u64) -> u64 {
    if bj_on == 1 {
        if lvl == 1 {
            rt_call2(bj_f_hmul1, d, b);
        } else {
            rt_call2(bj_f_hmul2, d, b);
        }
        return fe[(d + 3 * lvl) * NL] == 0;
    }
    if lvl == 1 {
        return h2c_mul_jac_tl(1, d, b, H_EFF_G1);
    }
    return h2c_mul_jac_tl(2, d, b, BLS_ABSX);
}

// ---- table lookups of the scalar multiplications (ct_g1_mul, ct_g2_mul) ----

var bj_r_lk1: u64;
var bj_r_lk2: u64;
// ct-public: kernel address
var bj_f_lk1: u64;
// ct-public: kernel address
var bj_f_lk2: u64;

// cmovcc dst, [base + disp] (cc 4: zero, 5: not zero); the load happens
// whatever the condition.
fn bj_cmovm(cc: u64, dst: u64, base: u64, disp: u64) -> u64 {
    bj_rexw(dst, base);
    bj_b(0x0f);
    bj_b(0x40 | cc);
    return bj_mem(dst, base, disp);
}

// d = (-1)^s entry e of the table at rsi (n points of m Fp elements; e, s
// the words at rbx, rbx + 8), as bls12381_curve.tl's ct_sm_lookup_tl: each
// element gathered by one cmp and six cmov from every entry, so the loads
// do not depend on e; the Y elements (m / 3 of them from m / 3) become p -
// Y when s is not 0, then one conditional subtraction (p - 0 = p is 0).
fn bj_gen_rlookup(n: u64, m: u64) -> u64 {
    let f = bj_rbegin(64);
    let i = 0;
    while i < m fuel 6 {
        bj_tzero();
        bj_ld(BJ_RSI, BJ_RSP, BJ_SA);
        bj_ld(BJ_RBX, BJ_RSP, BJ_SB);
        bj_ld(BJ_RAX, BJ_RBX, 0);
        let j = 0;
        while j < n fuel 16 {
            bj_immop(7, BJ_RAX, j);
            let l = 0;
            while l < 6 fuel 6 {
                bj_cmovm(4, bj_t[l], BJ_RSI, (j * m + i) * BJ_E1 + 8 * l);
                l = l + 1;
            }
            j = j + 1;
        }
        if i >= m / 3 && i < 2 * (m / 3) {
            bj_ld(BJ_RDX, BJ_RBX, 8);
            bj_s[0] = BJ_RAX;
            bj_s[1] = BJ_RDI;
            bj_s[2] = BJ_RSI;
            bj_s[3] = BJ_RBX;
            bj_s[4] = BJ_RCX;
            bj_s[5] = BJ_RBP;
            let l = 0;
            while l < 6 fuel 6 {
                bj_ld(bj_s[l], BJ_RIP, BJ_CP + 8 * l);
                l = l + 1;
            }
            bj_alu(BJ_SUB, bj_s[0], bj_t[0]);
            l = 1;
            while l < 6 fuel 5 {
                bj_alu(BJ_SBB, bj_s[l], bj_t[l]);
                l = l + 1;
            }
            bj_immop(7, BJ_RDX, 0);
            l = 0;
            while l < 6 fuel 6 {
                bj_cmov(5, bj_t[l], bj_s[l]);
                l = l + 1;
            }
            bj_condsub();
        }
        bj_tstore(0, BJ_SD, i * BJ_E1);
        i = i + 1;
    }
    bj_rend(64);
    return f;
}

// The lookups' routines and entry points (G1: 16 points of 3 elements,
// G2: 8 points of 6), called by bj_init.
fn bj_gen_sm() -> u64 {
    bj_r_lk1 = bj_gen_rlookup(16, 3);
    bj_r_lk2 = bj_gen_rlookup(8, 6);
    bj_f_lk1 = bj_entry(2, bj_r_lk1);
    bj_f_lk2 = bj_entry(2, bj_r_lk2);
    return 0;
}

// d = (-1)^s entry e of the G1 table t (16 points; e, s in limbs 0, 1 of
// slot b), every entry read.
// ct-public: d t b
@slots(fe, d, t, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS3 && t < BFP_NS96 && b < NSLOT)
fn ct_g1_lookup(d: u64, t: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_lk1, d, t | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_sm_lookup_tl(d, t, b, 16, 3);
        j = j + 1;
    }
    return 0;
}

// The same for the G2 table t (8 points).
// ct-public: d t b
@slots(fe, d, t, b)
@trusted("dispatches to JIT-generated code through call2 on fe slots")
@pre(d < BFP_NS6 && t < BFP_NS96 && b < NSLOT)
fn ct_g2_lookup(d: u64, t: u64, b: u64) -> u64 {
    let j = 0;
    while j < bj_on fuel 1 {
        // ct-trusted: this file's straight-line kernel (no branches, cmov)
        call2(bj_f_lk2, d, t | (b << 16));
        j = j + 1;
    }
    while j < 1 fuel 1 {
        ct_sm_lookup_tl(d, t, b, 8, 6);
        j = j + 1;
    }
    return 0;
}
@kinds("outside the node: compares its BJ_ kinds as numbers");
