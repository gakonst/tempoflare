// tvx/x86s.tl: the x86 half of tvx, the translation validator of tl0c's
// x86-64 output (drivers/tvx.tl). Two parts:
//
//   decoder   tvx86_dec(p) decodes the instruction at asm_code[p] into its
//             meaning: an operation (TVX86_O_*), an operand size, a
//             destination and a source operand (a register, the memory
//             operand, an immediate sign-extended the way x86 extends it),
//             the memory operand's base, index, scale and displacement, a
//             condition code and a branch target. It knows exactly the
//             forms tl0c's gen.tl emits (each instruction form of its
//             lowering, the prologue and epilogue, the vector and system
//             forms); any other byte sequence is not decoded (length 0,
//             tvx86_why = TVX86_W_FORM at tvx86_wp), never guessed.
//
//   executor  tvx86_run(fi) runs function fi's code symbolically on one
//             path of tvx/path.tl: registers and flags hold terms of
//             tvx/term.tl (flags lazily, as the operation that set them,
//             its operands and result, so a jcc or setcc reads the
//             canonical predicate: CF after add is CADD, after sub or cmp
//             ULT, after mul CMUL, ZF is EQ(result, 0)); the frame and the
//             pushes are a private stack map (not memory the source sees);
//             other memory, opaque calls, traps and returns go through
//             tvx/check.tl's effect API.
//
// Bytes are read from x86.tl's asm_code (the compiler runs in process).

// ---- operations ----
const TVX86_O_MOV = 1;
const TVX86_O_MOVZX = 2;      // source size tvx86_ssz (1 or 2)
const TVX86_O_ADD = 3;
const TVX86_O_OR = 4;
const TVX86_O_ADC = 5;
const TVX86_O_SBB = 6;
const TVX86_O_AND = 7;
const TVX86_O_SUB = 8;
const TVX86_O_XOR = 9;
const TVX86_O_CMP = 10;
const TVX86_O_TEST = 11;
const TVX86_O_MUL = 12;       // rdx:rax = rax * d
const TVX86_O_IMUL = 13;      // d = d * s (two operands) or d = s * imm (tvx86_n3)
const TVX86_O_DIV = 14;       // rax, rdx = rdx:rax / d, rdx:rax % d
const TVX86_O_NEG = 15;
const TVX86_O_NOT = 16;
const TVX86_O_SHL = 17;       // count: s (an immediate or cl)
const TVX86_O_SHR = 18;
const TVX86_O_SAR = 19;
const TVX86_O_ROL = 20;
const TVX86_O_ROR = 21;
const TVX86_O_BSWAP = 22;
const TVX86_O_BT = 23;        // CF = bit imm of d
const TVX86_O_SETCC = 24;     // d (a byte) = condition tvx86_cc
const TVX86_O_PUSH = 25;      // push s
const TVX86_O_POP = 26;       // pop into d
const TVX86_O_JCC = 27;       // to tvx86_tgt on tvx86_cc
const TVX86_O_JMP = 28;
const TVX86_O_CALL = 29;      // call rel32 to tvx86_tgt
const TVX86_O_RET = 30;
const TVX86_O_LEA = 31;
const TVX86_O_STC = 32;
const TVX86_O_CMC = 33;
const TVX86_O_UD2 = 34;
const TVX86_O_NOP = 35;       // nop forms, pause, prefetch
const TVX86_O_SYSCALL = 36;
const TVX86_O_CALLR = 37;     // call through a register (call2)
const TVX86_O_INC = 38;
const TVX86_O_DEC = 39;
const TVX86_O_SYS = 40;       // cpuid, xgetbv, rdtsc, lfence, mfence, sfence
const TVX86_O_VEC = 41;       // a VEX vector form (vcopy, vzero, viszero, veq)
const TVX86_O_MOVNT = 42;     // movnti: a store
const TVX86_O_N = 43;

// ---- operand kinds ----
const TVX86_K_NONE = 0;
const TVX86_K_REG = 1;
const TVX86_K_MEM = 2;
const TVX86_K_IMM = 3;

const TVX86_NONE = 255;       // no base or index register

// ---- why an instruction is not decoded ----
const TVX86_W_FORM = 1;       // a byte sequence outside tl0c's forms (at tvx86_wp)
const TVX86_W_END = 2;        // an instruction runs past the function's code

// The decoded instruction (tvx86_dec's outputs).
var tvx86_o: u64;             // TVX86_O_*
var tvx86_len: u64;
var tvx86_sz: u64;            // operand size in bytes: 1, 2, 4, 8
var tvx86_ssz: u64;           // movzx: the source's size
var tvx86_dk: u64;            // destination operand: TVX86_K_*
var tvx86_dr: u64;            // its register 0..15 (rax rcx rdx rbx rsp rbp rsi rdi r8..r15)
var tvx86_sk: u64;            // source operand
var tvx86_sr: u64;
var tvx86_imm: u64;           // the immediate (sign-extended to 64 bits where x86 does)
var tvx86_n3: u64;            // imul: 1 for the three-operand form (d = s * imm)
var tvx86_mb: u64;            // memory operand: base register or TVX86_NONE
var tvx86_mi: u64;            // index register or TVX86_NONE
var tvx86_ms: u64;            // scale 1, 2, 4, 8
var tvx86_md: u64;            // displacement, sign-extended
var tvx86_cc: u64;            // jcc / setcc condition (the low nibble of 0f 8x / 0f 9x)
var tvx86_tgt: u64;           // branch target (code offset)
var tvx86_lock: u64;          // a lock prefix
var tvx86_hi8: u64;           // a byte register operand named ah..bh (no REX)

// Decoder state.
var tvx86_lim: u64;           // the code ends here: reading at or past it is an error
var tvx86_bad: u64;
var tvx86_why: u64;           // TVX86_W_* of the last failure
var tvx86_wp: u64;            // its code offset
var tvx86_rg: u64;            // ModRM reg field with REX.R
var tvx86_ext: u64;           // ModRM reg field alone (an opcode extension)
var tvx86_rk: u64;            // ModRM r/m: TVX86_K_REG (tvx86_rr) or TVX86_K_MEM
var tvx86_rr: u64;

// Byte q of the code (0 and tvx86_bad past the limit).
@total fn tvx86_byte(q: u64) -> u64 {
    if q >= tvx86_lim || q >= ASM_CAP {
        tvx86_bad = 1;
        return 0;
    }
    return asm_code[q];
}

// The little-endian 32-bit value at q, sign-extended to 64 bits.
@total fn tvx86_s32(q: u64) -> u64 {
    if q >= ASM_CAP3 {
        tvx86_bad = 1;
        return 0;
    }
    let v = tvx86_byte(q) | (tvx86_byte(q + 1) << 8) | (tvx86_byte(q + 2) << 16) | (tvx86_byte(q + 3) << 24);
    if v >= 0x80000000 {
        v = v | 0xffffffff00000000;
    }
    return v;
}

// The 8-bit value at q, sign-extended.
@total fn tvx86_s8(q: u64) -> u64 {
    let v = tvx86_byte(q);
    if v >= 0x80 {
        v = v | 0xffffffffffffff00;
    }
    return v;
}

// The ModRM byte at q (with its SIB and displacement); rx, xx, bx the REX
// R, X and B bits. Sets tvx86_rg, tvx86_ext and the r/m operand. Returns
// the bytes it used, or 0 for a form tl0c does not emit (rip-relative).
@total fn tvx86_modrm(q: u64, rx: u64, xx: u64, bx: u64) -> u64 {
    if q >= ASM_CAP3 {
        tvx86_bad = 1;
        return 0;
    }
    let m = tvx86_byte(q);
    let md = m >> 6;
    let rm = m & 7;
    tvx86_ext = (m >> 3) & 7;
    tvx86_rg = tvx86_ext | ((rx & 1) << 3);
    if md == 3 {
        tvx86_rk = TVX86_K_REG;
        tvx86_rr = rm | ((bx & 1) << 3);
        return 1;
    }
    tvx86_rk = TVX86_K_MEM;
    tvx86_mb = TVX86_NONE;
    tvx86_mi = TVX86_NONE;
    tvx86_ms = 1;
    tvx86_md = 0;
    let n = 1;
    let d32 = 0;
    if rm == 4 {
        let s = tvx86_byte(q + 1);
        n = 2;
        let ix = (s >> 3) & 7;
        if ix != 4 || (xx & 1) != 0 {
            tvx86_mi = ix | ((xx & 1) << 3);
            tvx86_ms = 1 << ((s >> 6) & 3);
        }
        let bs = s & 7;
        if bs == 5 && md == 0 {
            d32 = 1;
        } else {
            tvx86_mb = bs | ((bx & 1) << 3);
        }
    } else if rm == 5 && md == 0 {
        return 0;
    } else {
        tvx86_mb = rm | ((bx & 1) << 3);
    }
    if md == 1 {
        tvx86_md = tvx86_s8(q + n);
        n = n + 1;
    } else if md == 2 || d32 == 1 {
        tvx86_md = tvx86_s32(q + n);
        n = n + 4;
    }
    return n;
}

// Put the ModRM r/m operand in the destination (w 0) or the source (w 1).
@total fn tvx86_rm_to(w: u64) -> u64 {
    if w == 0 {
        tvx86_dk = tvx86_rk;
        tvx86_dr = tvx86_rr;
    } else {
        tvx86_sk = tvx86_rk;
        tvx86_sr = tvx86_rr;
    }
    return 0;
}

// The decode failed at p: record why; 0 (the length of no instruction).
@total fn tvx86_unknown(p: u64) -> u64 {
    tvx86_why = TVX86_W_FORM;
    tvx86_wp = p;
    tvx86_len = 0;
    return 0;
}

// ALU operation of the classic opcode group n (00-3f >> 3, 80-83 /n).
@total fn tvx86_alu(n: u64) -> u64 {
    if n == 0 {
        return TVX86_O_ADD;
    }
    if n == 1 {
        return TVX86_O_OR;
    }
    if n == 2 {
        return TVX86_O_ADC;
    }
    if n == 3 {
        return TVX86_O_SBB;
    }
    if n == 4 {
        return TVX86_O_AND;
    }
    if n == 5 {
        return TVX86_O_SUB;
    }
    if n == 6 {
        return TVX86_O_XOR;
    }
    return TVX86_O_CMP;
}

// Shift group /n of c1, d1, d3: 0 for a form tl0c does not emit.
@total fn tvx86_shop(n: u64) -> u64 {
    if n == 0 {
        return TVX86_O_ROL;
    }
    if n == 1 {
        return TVX86_O_ROR;
    }
    if n == 4 {
        return TVX86_O_SHL;
    }
    if n == 5 {
        return TVX86_O_SHR;
    }
    if n == 7 {
        return TVX86_O_SAR;
    }
    return 0;
}

// A VEX instruction at p (c4 or c5 at p): vmovdqu load/store, vpor, vpxor
// (map 0f) and vptest (map 0f38), each with a ModRM.
@total fn tvx86_vex(p: u64) -> u64 {
    if p >= ASM_CAP - 32 {
        return tvx86_unknown(p);
    }
    let v0 = tvx86_byte(p);
    let q = p + 2;
    let map = 1;
    let rx = 0;
    let xx = 0;
    let bx = 0;
    if v0 == 0xc5 {
        rx = ((tvx86_byte(p + 1) >> 7) & 1) ^ 1;
    } else {
        let b1 = tvx86_byte(p + 1);
        rx = ((b1 >> 7) & 1) ^ 1;
        xx = ((b1 >> 6) & 1) ^ 1;
        bx = ((b1 >> 5) & 1) ^ 1;
        map = b1 & 31;
        q = p + 3;
    }
    let op = tvx86_byte(q);
    let ok = 0;
    if map == 1 && (op == 0x6f || op == 0x7f || op == 0xeb || op == 0xef) {
        ok = 1;
    }
    if map == 2 && op == 0x17 {
        ok = 1;
    }
    if ok == 0 {
        return tvx86_unknown(p);
    }
    let n = tvx86_modrm(q + 1, rx, xx, bx);
    if n == 0 {
        return tvx86_unknown(p);
    }
    tvx86_o = TVX86_O_VEC;
    if tvx86_rk == TVX86_K_MEM {
        tvx86_dk = TVX86_K_MEM;
    }
    return q + 1 + n;
}

// The two-byte (0f) opcode at q (p the instruction's start); w, rx, xx, bx
// the REX bits, sz the operand size.
@total fn tvx86_dec0f(p: u64, q: u64, w: u64, rx: u64, xx: u64, bx: u64, sz: u64) -> u64 {
    if q >= ASM_CAP - 32 || p > q {
        return tvx86_unknown(p);
    }
    let op = tvx86_byte(q);
    let r = q + 1;
    if op == 0x05 {
        tvx86_o = TVX86_O_SYSCALL;
        return r;
    }
    if op == 0x0b {
        tvx86_o = TVX86_O_UD2;
        return r;
    }
    if op == 0x31 || op == 0xa2 {
        tvx86_o = TVX86_O_SYS;
        return r;
    }
    if op == 0x01 && tvx86_byte(r) == 0xd0 {
        tvx86_o = TVX86_O_SYS;
        return r + 1;
    }
    if op == 0xae {
        let m = tvx86_byte(r);
        if m == 0xe8 || m == 0xf0 || m == 0xf8 {
            tvx86_o = TVX86_O_SYS;
            return r + 1;
        }
        return tvx86_unknown(p);
    }
    if op >= 0x80 && op <= 0x8f {
        tvx86_o = TVX86_O_JCC;
        tvx86_cc = op & 15;
        tvx86_tgt = wadd(r + 4, tvx86_s32(r));
        return r + 4;
    }
    if op >= 0xc8 && op <= 0xcf {
        tvx86_o = TVX86_O_BSWAP;
        tvx86_sz = sz;
        tvx86_dk = TVX86_K_REG;
        tvx86_dr = (op & 7) | ((bx & 1) << 3);
        return r;
    }
    // the ModRM forms
    let n = tvx86_modrm(r, rx, xx, bx);
    if n == 0 {
        return tvx86_unknown(p);
    }
    let e = r + n;
    if op == 0x18 || op == 0x1f {
        // prefetcht0 (0f 18 /1), nop r/m (0f 1f /0)
        if (op == 0x18 && tvx86_ext != 1) || (op == 0x1f && tvx86_ext != 0) {
            return tvx86_unknown(p);
        }
        tvx86_o = TVX86_O_NOP;
        return e;
    }
    if op >= 0x90 && op <= 0x9f {
        tvx86_o = TVX86_O_SETCC;
        tvx86_cc = op & 15;
        tvx86_sz = 1;
        tvx86_rm_to(0);
        return e;
    }
    if op == 0xaf {
        tvx86_o = TVX86_O_IMUL;
        tvx86_sz = sz;
        tvx86_dk = TVX86_K_REG;
        tvx86_dr = tvx86_rg;
        tvx86_rm_to(1);
        return e;
    }
    if op == 0xb6 || op == 0xb7 {
        tvx86_o = TVX86_O_MOVZX;
        tvx86_sz = sz;
        tvx86_ssz = 1;
        if op == 0xb7 {
            tvx86_ssz = 2;
        }
        tvx86_dk = TVX86_K_REG;
        tvx86_dr = tvx86_rg;
        tvx86_rm_to(1);
        return e;
    }
    if op == 0xba && tvx86_ext == 4 {
        tvx86_o = TVX86_O_BT;
        tvx86_sz = sz;
        tvx86_rm_to(0);
        tvx86_sk = TVX86_K_IMM;
        tvx86_imm = tvx86_byte(e);
        return e + 1;
    }
    if op == 0xc3 && tvx86_rk == TVX86_K_MEM {
        tvx86_o = TVX86_O_MOVNT;
        tvx86_sz = sz;
        tvx86_dk = TVX86_K_MEM;
        tvx86_sk = TVX86_K_REG;
        tvx86_sr = tvx86_rg;
        return e;
    }
    return tvx86_unknown(p);
}

// Decode the instruction at p (the code ends at tvx86_lim): its length,
// or 0 when it is not one of tl0c's forms (tvx86_why, tvx86_wp say why).
@total fn tvx86_dec(p: u64) -> u64 {
    tvx86_o = 0;
    tvx86_len = 0;
    tvx86_sz = 8;
    tvx86_ssz = 0;
    tvx86_dk = TVX86_K_NONE;
    tvx86_dr = 0;
    tvx86_sk = TVX86_K_NONE;
    tvx86_sr = 0;
    tvx86_imm = 0;
    tvx86_n3 = 0;
    tvx86_mb = TVX86_NONE;
    tvx86_mi = TVX86_NONE;
    tvx86_ms = 1;
    tvx86_md = 0;
    tvx86_cc = 0;
    tvx86_tgt = 0;
    tvx86_lock = 0;
    tvx86_hi8 = 0;
    tvx86_bad = 0;
    if p >= ASM_CAP - 32 {
        return tvx86_unknown(p);
    }
    let l = tvx86_dec1(p);
    if tvx86_bad != 0 {
        tvx86_why = TVX86_W_END;
        tvx86_wp = p;
        tvx86_len = 0;
        return 0;
    }
    if l <= p || l - p > 15 || tvx86_hi8 != 0 {
        return tvx86_unknown(p);
    }
    tvx86_len = l - p;
    return l - p;
}

// A byte register operand r named without a REX prefix: 4..7 are ah..bh.
@total fn tvx86_chk8(r: u64, rex: u64) -> u64 {
    if rex == 0 && r >= 4 && r < 8 {
        tvx86_hi8 = 1;
    }
    return 0;
}

// The instruction at p: the offset where it ends, or 0 (not decoded).
// tvx86_dec0f and tvx86_vex return the same.
@total fn tvx86_dec1(p: u64) -> u64 {
    if p >= ASM_CAP - 32 {
        return tvx86_unknown(p);
    }
    let q = p;
    let lock = 0;
    let b = tvx86_byte(q);
    // the prefixes tl0c emits: 66 (nops), f3 (pause), f0 (lock or [rsp], 0)
    if b == 0x66 {
        let k = 0;
        while (b == 0x66 || b == 0x2e) && k < 8 fuel 8 {
            q = q + 1;
            b = tvx86_byte(q);
            k = k + 1;
        }
        if b == 0x90 && k == 1 {
            tvx86_o = TVX86_O_NOP;
            return q + 1;
        }
        if b == 0x0f && tvx86_byte(q + 1) == 0x1f {
            let n = tvx86_modrm(q + 2, 0, 0, 0);
            if n == 0 || tvx86_ext != 0 {
                return tvx86_unknown(p);
            }
            tvx86_o = TVX86_O_NOP;
            return q + 2 + n;
        }
        return tvx86_unknown(p);
    }
    if b == 0xf3 {
        if tvx86_byte(q + 1) == 0x90 {
            tvx86_o = TVX86_O_NOP;
            return q + 2;
        }
        return tvx86_unknown(p);
    }
    if b == 0xf0 {
        lock = 1;
        q = q + 1;
        b = tvx86_byte(q);
    }
    if b == 0xc4 || b == 0xc5 {
        if lock != 0 {
            return tvx86_unknown(p);
        }
        return tvx86_vex(p);
    }
    let rex = 0;
    let w = 0;
    let rx = 0;
    let xx = 0;
    let bx = 0;
    if b >= 0x40 && b <= 0x4f {
        rex = 1;
        w = (b >> 3) & 1;
        rx = (b >> 2) & 1;
        xx = (b >> 1) & 1;
        bx = b & 1;
        q = q + 1;
        b = tvx86_byte(q);
    }
    tvx86_lock = lock;
    let sz = 4;
    if w == 1 {
        sz = 8;
    }
    let r = q + 1;
    if lock != 0 && !(b == 0x83 && w == 1) {
        return tvx86_unknown(p);
    }
    if b == 0x0f {
        return tvx86_dec0f(p, r, w, rx, xx, bx, sz);
    }
    // the ALU block 00-3f: op r/m,r (0, 1), op r,r/m (2, 3), al/eax,imm (4, 5)
    if b < 0x40 && (b & 7) < 6 {
        let lo = b & 7;
        tvx86_o = tvx86_alu(b >> 3);
        tvx86_sz = sz;
        if lo == 0 || lo == 2 || lo == 4 {
            tvx86_sz = 1;
        }
        if lo == 4 {
            tvx86_dk = TVX86_K_REG;
            tvx86_dr = 0;
            tvx86_sk = TVX86_K_IMM;
            tvx86_imm = tvx86_byte(r);
            return r + 1;
        }
        if lo == 5 {
            tvx86_dk = TVX86_K_REG;
            tvx86_dr = 0;
            tvx86_sk = TVX86_K_IMM;
            tvx86_imm = tvx86_s32(r);
            if sz == 4 {
                tvx86_imm = tvx86_imm & 0xffffffff;
            }
            return r + 4;
        }
        let n = tvx86_modrm(r, rx, xx, bx);
        if n == 0 {
            return tvx86_unknown(p);
        }
        if lo == 0 || lo == 1 {
            tvx86_rm_to(0);
            tvx86_sk = TVX86_K_REG;
            tvx86_sr = tvx86_rg;
        } else {
            tvx86_dk = TVX86_K_REG;
            tvx86_dr = tvx86_rg;
            tvx86_rm_to(1);
        }
        if tvx86_sz == 1 {
            tvx86_chk8(tvx86_rg, rex);
            if tvx86_rk == TVX86_K_REG {
                tvx86_chk8(tvx86_rr, rex);
            }
        }
        return r + n;
    }
    if b >= 0x50 && b <= 0x5f {
        let rg = (b & 7) | (bx << 3);
        if b < 0x58 {
            tvx86_o = TVX86_O_PUSH;
            tvx86_sk = TVX86_K_REG;
            tvx86_sr = rg;
        } else {
            tvx86_o = TVX86_O_POP;
            tvx86_dk = TVX86_K_REG;
            tvx86_dr = rg;
        }
        return r;
    }
    if b == 0x68 {
        tvx86_o = TVX86_O_PUSH;
        tvx86_sk = TVX86_K_IMM;
        tvx86_imm = tvx86_s32(r);
        return r + 4;
    }
    if b == 0x69 || b == 0x6b {
        let n = tvx86_modrm(r, rx, xx, bx);
        if n == 0 {
            return tvx86_unknown(p);
        }
        tvx86_o = TVX86_O_IMUL;
        tvx86_n3 = 1;
        tvx86_sz = sz;
        tvx86_dk = TVX86_K_REG;
        tvx86_dr = tvx86_rg;
        tvx86_rm_to(1);
        if b == 0x69 {
            tvx86_imm = tvx86_s32(r + n);
            return r + n + 4;
        }
        tvx86_imm = tvx86_s8(r + n);
        return r + n + 1;
    }
    if b >= 0x80 && b <= 0x83 && b != 0x82 {
        let n = tvx86_modrm(r, rx, xx, bx);
        if n == 0 {
            return tvx86_unknown(p);
        }
        tvx86_o = tvx86_alu(tvx86_ext);
        tvx86_sz = sz;
        tvx86_rm_to(0);
        tvx86_sk = TVX86_K_IMM;
        let e = r + n;
        if b == 0x80 {
            tvx86_sz = 1;
            if tvx86_rk == TVX86_K_REG {
                tvx86_chk8(tvx86_rr, rex);
            }
            tvx86_imm = tvx86_byte(e);
            return e + 1;
        }
        if b == 0x81 {
            tvx86_imm = tvx86_s32(e);
            if sz == 4 {
                tvx86_imm = tvx86_imm & 0xffffffff;
            }
            return e + 4;
        }
        tvx86_imm = tvx86_s8(e);
        if sz == 4 {
            tvx86_imm = tvx86_imm & 0xffffffff;
        }
        return e + 1;
    }
    if b == 0x84 || b == 0x85 || (b >= 0x88 && b <= 0x8b) || b == 0x8d {
        let n = tvx86_modrm(r, rx, xx, bx);
        if n == 0 {
            return tvx86_unknown(p);
        }
        tvx86_sz = sz;
        if b == 0x84 || b == 0x88 || b == 0x8a {
            tvx86_sz = 1;
            tvx86_chk8(tvx86_rg, rex);
            if tvx86_rk == TVX86_K_REG {
                tvx86_chk8(tvx86_rr, rex);
            }
        }
        if b == 0x84 || b == 0x85 {
            tvx86_o = TVX86_O_TEST;
        } else if b == 0x8d {
            if tvx86_rk != TVX86_K_MEM {
                return tvx86_unknown(p);
            }
            tvx86_o = TVX86_O_LEA;
        } else {
            tvx86_o = TVX86_O_MOV;
        }
        if b == 0x84 || b == 0x85 || b == 0x88 || b == 0x89 {
            tvx86_rm_to(0);
            tvx86_sk = TVX86_K_REG;
            tvx86_sr = tvx86_rg;
        } else {
            tvx86_dk = TVX86_K_REG;
            tvx86_dr = tvx86_rg;
            tvx86_rm_to(1);
        }
        return r + n;
    }
    if b == 0x90 && rex == 0 {
        tvx86_o = TVX86_O_NOP;
        return r;
    }
    if b >= 0xb8 && b <= 0xbf {
        tvx86_o = TVX86_O_MOV;
        tvx86_dk = TVX86_K_REG;
        tvx86_dr = (b & 7) | (bx << 3);
        tvx86_sk = TVX86_K_IMM;
        if w == 1 {
            tvx86_imm = (tvx86_s32(r) & 0xffffffff) | (tvx86_s32(r + 4) << 32);
            tvx86_sz = 8;
            return r + 8;
        }
        tvx86_imm = tvx86_s32(r) & 0xffffffff;
        tvx86_sz = 4;
        return r + 4;
    }
    if b == 0xc1 || b == 0xd1 || b == 0xd3 {
        let n = tvx86_modrm(r, rx, xx, bx);
        if n == 0 {
            return tvx86_unknown(p);
        }
        tvx86_o = tvx86_shop(tvx86_ext);
        if tvx86_o == 0 {
            return tvx86_unknown(p);
        }
        tvx86_sz = sz;
        tvx86_rm_to(0);
        let e = r + n;
        if b == 0xc1 {
            tvx86_sk = TVX86_K_IMM;
            tvx86_imm = tvx86_byte(e);
            return e + 1;
        }
        if b == 0xd1 {
            tvx86_sk = TVX86_K_IMM;
            tvx86_imm = 1;
            return e;
        }
        tvx86_sk = TVX86_K_REG;
        tvx86_sr = 1;
        return e;
    }
    if b == 0xc3 && rex == 0 {
        tvx86_o = TVX86_O_RET;
        return r;
    }
    if b == 0xc6 || b == 0xc7 {
        let n = tvx86_modrm(r, rx, xx, bx);
        if n == 0 || tvx86_ext != 0 {
            return tvx86_unknown(p);
        }
        tvx86_o = TVX86_O_MOV;
        tvx86_rm_to(0);
        tvx86_sk = TVX86_K_IMM;
        let e = r + n;
        if b == 0xc6 {
            tvx86_sz = 1;
            if tvx86_rk == TVX86_K_REG {
                tvx86_chk8(tvx86_rr, rex);
            }
            tvx86_imm = tvx86_byte(e);
            return e + 1;
        }
        tvx86_sz = sz;
        tvx86_imm = tvx86_s32(e);
        if sz == 4 {
            tvx86_imm = tvx86_imm & 0xffffffff;
        }
        return e + 4;
    }
    if (b == 0xe8 || b == 0xe9) && rex == 0 {
        tvx86_o = TVX86_O_CALL;
        if b == 0xe9 {
            tvx86_o = TVX86_O_JMP;
        }
        tvx86_tgt = wadd(r + 4, tvx86_s32(r));
        return r + 4;
    }
    if b == 0xf6 || b == 0xf7 {
        let n = tvx86_modrm(r, rx, xx, bx);
        if n == 0 {
            return tvx86_unknown(p);
        }
        tvx86_sz = sz;
        if b == 0xf6 {
            tvx86_sz = 1;
            if tvx86_rk == TVX86_K_REG {
                tvx86_chk8(tvx86_rr, rex);
            }
        }
        tvx86_rm_to(0);
        let e = r + n;
        let x = tvx86_ext;
        if x == 0 {
            tvx86_o = TVX86_O_TEST;
            tvx86_sk = TVX86_K_IMM;
            if b == 0xf6 {
                tvx86_imm = tvx86_byte(e);
                return e + 1;
            }
            tvx86_imm = tvx86_s32(e);
            if sz == 4 {
                tvx86_imm = tvx86_imm & 0xffffffff;
            }
            return e + 4;
        }
        if b == 0xf6 {
            return tvx86_unknown(p);
        }
        if x == 2 {
            tvx86_o = TVX86_O_NOT;
        } else if x == 3 {
            tvx86_o = TVX86_O_NEG;
        } else if x == 4 {
            tvx86_o = TVX86_O_MUL;
        } else if x == 6 {
            tvx86_o = TVX86_O_DIV;
        } else {
            return tvx86_unknown(p);
        }
        return e;
    }
    if b == 0xf9 && rex == 0 {
        tvx86_o = TVX86_O_STC;
        return r;
    }
    if b == 0xf5 && rex == 0 {
        tvx86_o = TVX86_O_CMC;
        return r;
    }
    if b == 0xfe || b == 0xff {
        let n = tvx86_modrm(r, rx, xx, bx);
        if n == 0 {
            return tvx86_unknown(p);
        }
        let x = tvx86_ext;
        tvx86_sz = sz;
        if b == 0xfe {
            tvx86_sz = 1;
            if x > 1 {
                return tvx86_unknown(p);
            }
        }
        tvx86_rm_to(0);
        if x == 0 {
            tvx86_o = TVX86_O_INC;
            return r + n;
        }
        if x == 1 {
            tvx86_o = TVX86_O_DEC;
            return r + n;
        }
        if x == 2 && tvx86_rk == TVX86_K_REG && w == 0 {
            tvx86_o = TVX86_O_CALLR;
            return r + n;
        }
        if x == 6 && w == 0 {
            tvx86_o = TVX86_O_PUSH;
            tvx86_dk = TVX86_K_NONE;
            tvx86_rm_to(1);
            return r + n;
        }
        return tvx86_unknown(p);
    }
    return tvx86_unknown(p);
}

// ---- printing ----

// The name of symbol s.
fn tvx86_put_sym(s: u64) -> u64 {
    if s >= SYM_CAP {
        return 0;
    }
    let a = sym_start[s];
    let n = sym_len[s];
    if a >= POOL_CAP || n > POOL_CAP - a {
        return 0;
    }
    let i = 0;
    while i < n && i < 4096 fuel 4096 {
        let j = a + i;
        if j >= POOL_CAP {
            return 0;
        }
        put(sym_pool[j]);
        i = i + 1;
    }
    return 0;
}

// v in hex, at least d digits (d <= 16).
fn tvx86_put_hex(v: u64, d: u64) -> u64 {
    let n = 16;
    while n > 1 && n > d && ((v >> ((n - 1) * 4)) & 15) == 0 fuel 16 {
        n = n - 1;
    }
    while n > 0 fuel 16 {
        n = n - 1;
        let x = (v >> ((n * 4) & 63)) & 15;
        if x < 10 {
            put('0' + x);
        } else {
            put('a' + x - 10);
        }
    }
    return 0;
}

// The bytes of code p.. up to n of them (to lim), as hex pairs.
fn tvx86_put_bytes(p: u64, n: u64, lim: u64) -> u64 {
    if p >= ASM_CAP {
        return 0;
    }
    let i = 0;
    while i < n && i < 16 fuel 16 {
        let q = p + i;
        if q >= lim || q >= ASM_CAP {
            return 0;
        }
        if i > 0 {
            put(' ');
        }
        tvx86_put_hex(asm_code[q], 2);
        i = i + 1;
    }
    return 0;
}

// ==== the symbolic executor ====

// Why a path is not run (TVO_SKIP) or the code is wrong (TVO_BAD): the
// reason codes tvx86_rname names.
const TVX86_R_INSN = 1;       // a byte sequence the decoder does not know
const TVX86_R_LOOP = 2;       // a backward jump (loops are v2)
const TVX86_R_CALL2 = 3;      // call through a register (call2)
const TVX86_R_SYSCALL = 4;    // a syscall other than exit
const TVX86_R_VECTOR = 5;
const TVX86_R_SYS = 6;        // cpuid, xgetbv, rdtsc, fences, movnti, lock
const TVX86_R_FLAGS = 7;      // a flag read the lifter does not model
const TVX86_R_STACK = 8;      // a stack address used as a value, or a frame access it does not model
const TVX86_R_JUMP = 9;       // a jump out of the function, not to the trap
const TVX86_R_RTCALL = 10;    // a call to code that is not a function (runtime routine)
const TVX86_R_DIV = 11;       // a divide with rdx not 0, or a 32-bit divide
const TVX86_R_STEPS = 12;     // the path ran past its instruction budget
const TVX86_R_NARROW = 13;    // an 8/16/32-bit form it does not model
const TVX86_R_ENTRY = 14;     // the function's label is outside its code
const TVX86_R_FULL = 15;      // the effect or term tables filled
const TVX86_B_SAVED = 20;     // BAD: a callee-saved register (or r10) not restored at ret
const TVX86_B_RSP = 21;       // BAD: rsp at ret is not the entry rsp
const TVX86_B_END = 22;       // BAD: execution ran off the end of the code
const TVX86_B_TRAPPC = 23;    // BAD: executed ud2 inside a function

// The outcome after a call to a callee that never returns (tl0c emits
// nothing meaningful after it); check.tl's TVO_NORET.
const TVX86_NORET = 7;

const TVX86_STEPS = 1048576;
const TVX86_SB = 17592186044416;      // 2^44: the raw value of the entry rsp
const TVX86_FSN = 65536;              // frame cells (8 bytes each)
const TVX86_FLO = 17592185522176;     // the lowest: SB - 8 * (FSN - 256)
const TVX86_NOP = 18446744073709551615;   // no predicate (a flag not modelled)

// Flag kinds: what the last flag-setting instruction was.
const TVX86_F_UNDEF = 0;
const TVX86_F_ADD = 1;        // fa + fb (zero-extended operands), result fr
const TVX86_F_SUB = 2;        // fa - fb (also cmp)
const TVX86_F_LOGIC = 3;      // and, or, xor, test: CF = OF = 0
const TVX86_F_MUL = 4;        // fa * fb (CF only)
const TVX86_F_RES = 5;        // ZF, SF of fr only (shifts, neg, inc, dec, adc, sbb)

var tvx86_r: [u64; 16];       // register terms (or a raw stack address)
var tvx86_rs: [u64; 16];      // 1: the register holds a stack address (raw)
var tvx86_lb: [u64; 16];      // its low byte's term + 1 after a byte write, else 0
var tvx86_r0: [u64; 16];      // the entry terms
var tvx86_fv: [u64; TVX86_FSN];   // frame cells: term or raw stack address
var tvx86_fs: [u64; TVX86_FSN];   // 1: a stack address
var tvx86_fg: [u64; TVX86_FSN];   // the run that wrote it
var tvx86_gen: u64;
var tvx86_fk: u64;
var tvx86_fa: u64;
var tvx86_fb: u64;
var tvx86_fr: u64;
var tvx86_fsz: u64;
var tvx86_fcfk: u64;          // CF: 0 from the kind, 1 tvx86_fcf, 2 not modelled
var tvx86_fcf: u64;
var tvx86_f10: u64;           // the flags came from an op on r10: 1 a cmp with a constant near ASM_MAX_DEPTH (the depth guard's), 2 any other
var tvx86_mpos: u64;          // TVX_MUT's flipped jcc: its offset + 1 (0: none)
var tvx86_mhit: u64;          // some path executed it
var tvx86_np: u64;            // this function's argument count
var tvx86_next: u64;          // where execution continues
var tvx86_eas: u64;           // the memory operand: 1 a frame address (raw tvx86_eav)
var tvx86_eav: u64;
var tvx86_badreg: u64;        // the register a TVX86_B_SAVED names
var tvx86_fpos: [u64; MAX_FN];    // each function's entry offset
var tvx86_ready: u64;
var tvx86_mono: u64;          // tvx86_fpos increases
var tvx86_ninsn: u64;         // instructions run (all paths)

var tvx86_names: [u8; 512] = "insn\0loop\0call2\0syscall\0vector\0sys\0flags\0stack\0jump\0rtcall\0div\0steps\0narrow\0entry\0full\0shift-count\0\0\0\0callee-saved\0rsp\0end\0ud2\0";

// Put the name of reason code c.
fn tvx86_rname(c: u64) -> u64 {
    let i = 0;
    let k = 1;
    while k < c && i < 512 fuel 512 {
        if tvx86_names[i] == 0 {
            k = k + 1;
        }
        i = i + 1;
    }
    let n = 0;
    while i < 512 && tvx86_names[i] != 0 && n < 32 fuel 512 {
        put(tvx86_names[i]);
        i = i + 1;
        n = n + 1;
    }
    if c == TVX86_B_SAVED {
        put('-');
        put_num(tvx86_badreg);
    }
    return 0;
}

// End the path: outside v1 (TVO_SKIP) or wrong (TVO_BAD).
fn tvx86_skip(c: u64) -> u64 {
    tvc_out(TVC_X86, TVO_SKIP, c);
    return 0;
}
fn tvx86_bad(c: u64) -> u64 {
    tvc_out(TVC_X86, TVO_BAD, c);
    return 0;
}

// The code offset of label l, or ASM_CAP when unbound.
@total fn tvx86_lpos(l: u64) -> u64 {
    if l >= ASM_MAX_LABELS {
        return ASM_CAP;
    }
    let v = asm_label_pos[l];
    if v == 0 || v > ASM_CAP {
        return ASM_CAP;
    }
    return v - 1;
}

// Function i's entry (its label's offset), or ASM_CAP.
fn tvx86_entry(i: u64) -> u64 {
    if i >= MAX_FN {
        return ASM_CAP;
    }
    let s = fl_sym[i];
    if s >= SYM_CAP {
        return ASM_CAP;
    }
    return tvx86_lpos(fn_label[s]);
}

// TVX86_TRACE=k in the environment: trace function k's runs (k = index + 1).
var tvx86_trace: u64;
var tvx86_tron: u64;
var tvx86_env: [u8; 65536];
var tvx86_env_p: [u8; 24] = "/proc/self/environ";
var tvx86_env_k: [u8; 16] = "TVX86_TRACE=";

fn tvx86_read_env() -> u64 {
    let fd = sys_open(bufaddr(tvx86_env_p), 0, 0);
    if fd >= 0x8000000000000000 {
        return 0;
    }
    let n = read(fd, tvx86_env, 0, 65535);
    sys_close(fd);
    if n > 65535 {
        return 0;
    }
    let i = 0;
    while i + 12 < n && i < 65500 fuel 65536 {
        if i == 0 || tvx86_env[i - 1] == 0 {
            let k = 0;
            while k < 12 && tvx86_env[i + k] == tvx86_env_k[k] fuel 12 {
                k = k + 1;
            }
            if k == 12 {
                let j = i + 12;
                let v = 0;
                let w = 0;
                while w < 12 fuel 12 {
                    if j >= n || j >= 65535 {
                        break;
                    }
                    let d = tvx86_env[j];
                    if d < '0' || d > '9' || v >= 100000000 {
                        break;
                    }
                    v = v * 10 + (d - '0');
                    j = j + 1;
                    w = w + 1;
                }
                tvx86_trace = v;
                return 0;
            }
        }
        i = i + 1;
    }
    return 0;
}

// The entry table, once per compile.
fn tvx86_init() -> u64 {
    if tvx86_ready != 0 {
        return 0;
    }
    tvx86_ready = 1;
    tvx86_read_env();
    tvx86_mono = 1;
    let i = 0;
    let last = 0;
    while i < n_fl && i < MAX_FN fuel MAX_FN {
        let e = tvx86_entry(i);
        tvx86_fpos[i] = e;
        if i > 0 && e <= last {
            tvx86_mono = 0;
        }
        last = e;
        i = i + 1;
    }
    return 0;
}

// The function whose entry is code offset t, or MAX_FN.
fn tvx86_fn_at(t: u64) -> u64 {
    let n = n_fl;
    if n > MAX_FN {
        n = MAX_FN;
    }
    if tvx86_mono != 0 {
        let lo = 0;
        let hi = n;
        let it = 0;
        while lo < hi && it < 64 fuel 64 {
            it = it + 1;
            let m = lo + (hi - lo) / 2;
            if m >= MAX_FN {
                return MAX_FN;
            }
            let v = tvx86_fpos[m];
            if v == t {
                return m;
            }
            if v < t {
                lo = m + 1;
            } else {
                hi = m;
            }
        }
        return MAX_FN;
    }
    let i = 0;
    while i < n fuel MAX_FN {
        if tvx86_fpos[i] == t {
            return i;
        }
        i = i + 1;
    }
    return MAX_FN;
}

// ---- values of a size ----

// t's low sz bytes.
fn tvx86_mask(t: u64, sz: u64) -> u64 {
    if sz == 1 {
        return tvt_zx8(t);
    }
    if sz == 2 {
        return tvt_and(t, tvt_k(0xffff));
    }
    if sz == 4 {
        return tvt_zx32(t);
    }
    return t;
}

// The largest unsigned value of sz bytes, and the largest signed one.
@total fn tvx86_umax(sz: u64) -> u64 {
    if sz == 1 {
        return 0xff;
    }
    if sz == 2 {
        return 0xffff;
    }
    if sz == 4 {
        return 0xffffffff;
    }
    return 0xffffffffffffffff;
}
@total fn tvx86_smax(sz: u64) -> u64 {
    return tvx86_umax(sz) >> 1;
}

// ---- registers ----

// Register r's low sz bytes as a term.
fn tvx86_greg(r: u64, sz: u64) -> u64 {
    let i = r & 15;
    if tvx86_rs[i] != 0 {
        tvx86_skip(TVX86_R_STACK);
        return tvt_k(0);
    }
    let lb = tvx86_lb[i];
    if sz == 1 && lb != 0 {
        return lb - 1;
    }
    return tvx86_mask(tvx86_r[i], sz);
}

// Register r = v, all 64 bits (a 32-bit write's value is zero-extended by
// its caller).
fn tvx86_sreg(r: u64, v: u64) -> u64 {
    let i = r & 15;
    tvx86_r[i] = v;
    tvx86_rs[i] = 0;
    tvx86_lb[i] = 0;
    return 0;
}

// Register r gets the value v of an sz-byte write (v already its low sz
// bytes): 4 and 8 replace it (x86 zero-extends a 32-bit write), 1 and 2
// merge into its low bytes.
fn tvx86_wreg(r: u64, sz: u64, v: u64) -> u64 {
    let i = r & 15;
    if sz >= 4 {
        return tvx86_sreg(i, v);
    }
    if tvx86_rs[i] != 0 {
        return tvx86_skip(TVX86_R_STACK);
    }
    let old = tvx86_r[i];
    if sz == 1 {
        tvx86_r[i] = tvt_or(tvt_and(old, tvt_k(0xffffffffffffff00)), v);
        if v < 0xffffffffffffffff {
            tvx86_lb[i] = v + 1;
        }
        return 0;
    }
    tvx86_r[i] = tvt_or(tvt_and(old, tvt_k(0xffffffffffff0000)), v);
    tvx86_lb[i] = 0;
    return 0;
}

// ---- the frame ----

// The frame cell of raw stack address a (sz bytes), or TVX86_FSN.
fn tvx86_cell(a: u64, sz: u64) -> u64 {
    if sz != 8 || a < TVX86_FLO || (a & 7) != 0 {
        return TVX86_FSN;
    }
    let k = (a - TVX86_FLO) / 8;
    if k >= TVX86_FSN {
        return TVX86_FSN;
    }
    return k;
}

// The frame cell k's value; tvx86_eas = 1 when it is a stack address. A
// cell nobody wrote: a stack argument of this function (the caller pushed
// it: argument np-1-m at entry rsp + 8 + 8m), else an unknown.
fn tvx86_fget(k: u64) -> u64 {
    if k >= TVX86_FSN {
        return 0;
    }
    if tvx86_fg[k] == tvx86_gen {
        tvx86_eas = tvx86_fs[k];
        return tvx86_fv[k];
    }
    let a = TVX86_FLO + 8 * k;
    let v = 0;
    let np = tvx86_np;
    if a >= TVX86_SB + 8 && (np == 0 || np >= 4) {
        let m = (a - TVX86_SB - 8) / 8;
        if m < np {
            v = tvt_param(wsub(wsub(np, 1), m));
        } else {
            v = tvc_havoc(TVC_X86);
        }
    } else {
        v = tvc_havoc(TVC_X86);
    }
    tvx86_fg[k] = tvx86_gen;
    tvx86_fv[k] = v;
    tvx86_fs[k] = 0;
    tvx86_eas = 0;
    return v;
}

fn tvx86_fset(k: u64, v: u64, s: u64) -> u64 {
    if k >= TVX86_FSN {
        return 0;
    }
    tvx86_fg[k] = tvx86_gen;
    tvx86_fv[k] = v;
    tvx86_fs[k] = s;
    return 0;
}

// The decoded memory operand's address: a frame address (tvx86_eas = 1,
// raw in tvx86_eav) or a term (tvx86_eav).
fn tvx86_ea() -> u64 {
    tvx86_eas = 0;
    tvx86_eav = 0;
    let b = tvx86_mb;
    let x = tvx86_mi;
    if b < 16 && tvx86_rs[b & 15] != 0 {
        if x != TVX86_NONE {
            return tvx86_skip(TVX86_R_STACK);
        }
        tvx86_eas = 1;
        tvx86_eav = wadd(tvx86_r[b & 15], tvx86_md);
        return 0;
    }
    let t = tvt_k(tvx86_md);
    if b < 16 {
        t = tvt_add(t, tvx86_greg(b, 8));
    }
    if x < 16 {
        t = tvt_add(t, tvt_scale(tvx86_greg(x, 8), tvx86_ms));
    }
    tvx86_eav = t;
    return 0;
}

// Read sz bytes at the memory operand.
fn tvx86_rmem(sz: u64) -> u64 {
    tvx86_ea();
    if tvx86_eas != 0 {
        let k = tvx86_cell(tvx86_eav, sz);
        if k >= TVX86_FSN {
            tvx86_skip(TVX86_R_STACK);
            return tvt_k(0);
        }
        let v = tvx86_fget(k);
        if tvx86_eas != 0 {
            tvx86_skip(TVX86_R_STACK);
            return tvt_k(0);
        }
        return v;
    }
    return tvc_load(TVC_X86, tvx86_eav, sz);
}

// Write v (its low sz bytes) at the memory operand.
fn tvx86_wmem(sz: u64, v: u64) -> u64 {
    tvx86_ea();
    if tvx86_eas != 0 {
        let k = tvx86_cell(tvx86_eav, sz);
        if k >= TVX86_FSN {
            return tvx86_skip(TVX86_R_STACK);
        }
        return tvx86_fset(k, v, 0);
    }
    return tvc_eff_store(TVC_X86, tvx86_eav, sz, v);
}

// Operand (kind, reg) of sz bytes, zero-extended.
fn tvx86_rop(kind: u64, r: u64, sz: u64) -> u64 {
    if kind == TVX86_K_REG {
        return tvx86_greg(r, sz);
    }
    if kind == TVX86_K_MEM {
        return tvx86_rmem(sz);
    }
    if kind == TVX86_K_IMM {
        return tvt_k(tvx86_imm & tvx86_umax(sz));
    }
    tvx86_skip(TVX86_R_INSN);
    return tvt_k(0);
}

// Write the sz-byte value v (already masked) to operand (kind, reg).
fn tvx86_wop(kind: u64, r: u64, sz: u64, v: u64) -> u64 {
    if kind == TVX86_K_REG {
        return tvx86_wreg(r, sz, v);
    }
    if kind == TVX86_K_MEM {
        return tvx86_wmem(sz, v);
    }
    return tvx86_skip(TVX86_R_INSN);
}

// ---- flags ----

fn tvx86_setf(k: u64, a: u64, b: u64, r: u64, sz: u64) -> u64 {
    tvx86_fk = k;
    tvx86_fa = a;
    tvx86_fb = b;
    tvx86_fr = r;
    tvx86_fsz = sz;
    tvx86_fcfk = 0;
    tvx86_fcf = 0;
    tvx86_f10 = 0;
    return 0;
}

// CF as a predicate, or TVX86_NOP.
fn tvx86_cf() -> u64 {
    if tvx86_fcfk == 1 {
        return tvx86_fcf;
    }
    if tvx86_fcfk == 2 {
        return TVX86_NOP;
    }
    let k = tvx86_fk;
    if k == TVX86_F_ADD {
        if tvx86_fsz == 8 {
            return tvt_cadd(tvx86_fa, tvx86_fb);
        }
        return tvt_ult(tvt_k(tvx86_umax(tvx86_fsz)), tvt_add(tvx86_fa, tvx86_fb));
    }
    if k == TVX86_F_SUB {
        return tvt_ult(tvx86_fa, tvx86_fb);
    }
    if k == TVX86_F_LOGIC {
        return tvt_pk(0);
    }
    if k == TVX86_F_MUL && tvx86_fsz == 8 {
        return tvt_cmul(tvx86_fa, tvx86_fb);
    }
    return TVX86_NOP;
}

fn tvx86_zf() -> u64 {
    let k = tvx86_fk;
    if k == TVX86_F_SUB {
        return tvt_eq(tvx86_fa, tvx86_fb);
    }
    if k == TVX86_F_ADD || k == TVX86_F_LOGIC || k == TVX86_F_RES {
        return tvt_eq(tvx86_fr, tvt_k(0));
    }
    return TVX86_NOP;
}

fn tvx86_sf() -> u64 {
    let k = tvx86_fk;
    if k == TVX86_F_SUB || k == TVX86_F_ADD || k == TVX86_F_LOGIC || k == TVX86_F_RES {
        return tvt_ult(tvt_k(tvx86_smax(tvx86_fsz)), tvx86_fr);
    }
    return TVX86_NOP;
}

// Signed less (SF != OF), and less or equal (that or ZF).
fn tvx86_lt() -> u64 {
    if tvx86_fsz != 8 {
        return TVX86_NOP;
    }
    if tvx86_fk == TVX86_F_SUB {
        return tvt_slt(tvx86_fa, tvx86_fb);
    }
    if tvx86_fk == TVX86_F_LOGIC {
        return tvt_slt(tvx86_fr, tvt_k(0));
    }
    return TVX86_NOP;
}
fn tvx86_le() -> u64 {
    if tvx86_fsz != 8 {
        return TVX86_NOP;
    }
    if tvx86_fk == TVX86_F_SUB {
        return tvt_notp(tvt_slt(tvx86_fb, tvx86_fa));
    }
    if tvx86_fk == TVX86_F_LOGIC {
        return tvt_notp(tvt_slt(tvt_k(0), tvx86_fr));
    }
    return TVX86_NOP;
}

fn tvx86_npred(p: u64) -> u64 {
    if p == TVX86_NOP {
        return p;
    }
    return tvt_notp(p);
}

// CF or ZF (below or equal).
fn tvx86_be() -> u64 {
    if tvx86_fk == TVX86_F_SUB && tvx86_fcfk == 0 {
        return tvt_notp(tvt_ult(tvx86_fb, tvx86_fa));
    }
    let c = tvx86_cf();
    let z = tvx86_zf();
    if c == TVX86_NOP || z == TVX86_NOP {
        return TVX86_NOP;
    }
    if tvp_decide(c) != 0 {
        return tvt_pk(1);
    }
    return z;
}

// Condition cc (a jcc's or setcc's low nibble) as a predicate, or TVX86_NOP.
fn tvx86_cond(cc: u64) -> u64 {
    let c = cc & 15;
    if c == 2 {
        return tvx86_cf();
    }
    if c == 3 {
        return tvx86_npred(tvx86_cf());
    }
    if c == 4 {
        return tvx86_zf();
    }
    if c == 5 {
        return tvx86_npred(tvx86_zf());
    }
    if c == 6 {
        return tvx86_be();
    }
    if c == 7 {
        return tvx86_npred(tvx86_be());
    }
    if c == 8 {
        return tvx86_sf();
    }
    if c == 9 {
        return tvx86_npred(tvx86_sf());
    }
    if c == 12 {
        return tvx86_lt();
    }
    if c == 13 {
        return tvx86_npred(tvx86_lt());
    }
    if c == 14 {
        return tvx86_le();
    }
    if c == 15 {
        return tvx86_npred(tvx86_le());
    }
    return TVX86_NOP;
}

// ---- obligations: predicates the path must make false by its end ----

const TVX86_NOB = 256;
var tvx86_ob: [u64; TVX86_NOB];
var tvx86_nob: u64;
const TVX86_R_OBLIG = 16;     // a shift count the path never bounded by 63

fn tvx86_oblige(p: u64) -> u64 {
    let n = tvx86_nob;
    if n >= TVX86_NOB {
        return tvx86_skip(TVX86_R_FULL);
    }
    tvx86_ob[n] = p;
    tvx86_nob = n + 1;
    return 0;
}

// After both sides ran a path: 0 when every obligation the x86 side left
// is false on it, else TVX86_R_OBLIG (the x86 code is not shown to
// compute what the source does on this path).
fn tvx86_post() -> u64 {
    let i = 0;
    while i < tvx86_nob && i < TVX86_NOB fuel TVX86_NOB {
        if tvp_known(tvx86_ob[i]) != 0 {
            return TVX86_R_OBLIG;
        }
        i = i + 1;
    }
    return 0;
}

// ---- instructions ----

// An ALU op (add or adc sbb and sub xor cmp test) of the decoded
// instruction.
fn tvx86_alu_ex() -> u64 {
    let o = tvx86_o;
    let sz = tvx86_sz;
    let dk = tvx86_dk;
    let dr = tvx86_dr;
    // the stack pointer: add/sub rsp, imm
    if dk == TVX86_K_REG && tvx86_rs[dr & 15] != 0 {
        if sz == 8 && tvx86_sk == TVX86_K_IMM && (o == TVX86_O_ADD || o == TVX86_O_SUB) {
            let i = dr & 15;
            if o == TVX86_O_ADD {
                tvx86_r[i] = wadd(tvx86_r[i], tvx86_imm);
            } else {
                tvx86_r[i] = wsub(tvx86_r[i], tvx86_imm);
            }
            tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, 8);
            return 0;
        }
        return tvx86_skip(TVX86_R_STACK);
    }
    if sz == 2 {
        return tvx86_skip(TVX86_R_NARROW);
    }
    // xor r, r and sub r, r: 0 whatever r holds
    if (o == TVX86_O_XOR || o == TVX86_O_SUB) && dk == TVX86_K_REG && tvx86_sk == TVX86_K_REG && dr == tvx86_sr {
        let z = tvt_k(0);
        tvx86_wreg(dr, sz, z);
        tvx86_setf(TVX86_F_LOGIC, z, z, z, sz);
        return 0;
    }
    let a = tvx86_rop(dk, dr, sz);
    let b = tvx86_rop(tvx86_sk, tvx86_sr, sz);
    if o == TVX86_O_CMP {
        tvx86_setf(TVX86_F_SUB, a, b, tvx86_mask(tvt_sub(a, b), sz), sz);
        tvx86_f10 = 0;
        if dk == TVX86_K_REG && dr == 10 {
            tvx86_f10 = 2;
            if sz == 8 && tvt_isk(b) && tvt_kval(b) >= ASM_MAX_DEPTH / 2 && tvt_kval(b) <= ASM_MAX_DEPTH {
                tvx86_f10 = 1;
            }
        }
        return 0;
    }
    if o == TVX86_O_TEST {
        tvx86_setf(TVX86_F_LOGIC, a, b, tvt_and(a, b), sz);
        return 0;
    }
    if o == TVX86_O_ADD {
        let r = tvx86_mask(tvt_add(a, b), sz);
        tvx86_wop(dk, dr, sz, r);
        tvx86_setf(TVX86_F_ADD, a, b, r, sz);
        tvx86_f10 = dk == TVX86_K_REG && dr == 10;
        return 0;
    }
    if o == TVX86_O_SUB {
        let r = tvx86_mask(tvt_sub(a, b), sz);
        tvx86_wop(dk, dr, sz, r);
        tvx86_setf(TVX86_F_SUB, a, b, r, sz);
        tvx86_f10 = dk == TVX86_K_REG && dr == 10;
        return 0;
    }
    if o == TVX86_O_AND || o == TVX86_O_OR || o == TVX86_O_XOR {
        let r = 0;
        if o == TVX86_O_AND {
            r = tvt_and(a, b);
        } else if o == TVX86_O_OR {
            r = tvt_or(a, b);
        } else {
            r = tvt_xor(a, b);
        }
        tvx86_wop(dk, dr, sz, r);
        tvx86_setf(TVX86_F_LOGIC, a, b, r, sz);
        return 0;
    }
    // adc, sbb: the carry in is decided on the path
    if sz != 8 {
        return tvx86_skip(TVX86_R_NARROW);
    }
    let cp = tvx86_cf();
    if cp == TVX86_NOP {
        return tvx86_skip(TVX86_R_FLAGS);
    }
    let c = tvp_decide(cp);
    let r = 0;
    let cf = 0;
    if o == TVX86_O_ADC {
        r = tvt_add(a, b);
        cf = tvt_cadd(a, b);
        if c != 0 {
            r = tvt_add(r, tvt_k(1));
            let kb = tvt_kval(b);
            if tvt_isk(b) && kb < 0xffffffffffffffff {
                cf = tvt_cadd(a, tvt_k(kb + 1));
            } else if tvp_decide(cf) != 0 {
                cf = tvt_pk(1);
            } else {
                cf = tvt_eq(tvt_add(a, b), tvt_k(0xffffffffffffffff));
            }
        }
    } else {
        r = tvt_sub(a, b);
        cf = tvt_ult(a, b);
        if c != 0 {
            r = tvt_sub(r, tvt_k(1));
            let kb = tvt_kval(b);
            if tvt_isk(b) && kb < 0xffffffffffffffff {
                cf = tvt_ult(a, tvt_k(kb + 1));
            } else if tvp_decide(cf) != 0 {
                cf = tvt_pk(1);
            } else {
                cf = tvt_eq(a, b);
            }
        }
    }
    tvx86_wop(dk, dr, sz, r);
    tvx86_setf(TVX86_F_RES, a, b, r, sz);
    tvx86_fcfk = 1;
    tvx86_fcf = cf;
    return 0;
}

// A shift or rotate.
fn tvx86_shift_ex() -> u64 {
    let o = tvx86_o;
    let sz = tvx86_sz;
    if sz != 8 && (sz != 4 || o == TVX86_O_SAR || o == TVX86_O_ROL || o == TVX86_O_ROR) {
        return tvx86_skip(TVX86_R_NARROW);
    }
    let m = 63;
    if sz == 4 {
        m = 31;
    }
    let x = tvx86_rop(tvx86_dk, tvx86_dr, sz);
    let cnt = 0;
    let undef = 0;
    if tvx86_sk == TVX86_K_IMM {
        let c = tvx86_imm & m;
        if c == 0 {
            return 0;
        }
        cnt = tvt_k(c);
    } else {
        let c = tvx86_greg(1, 8);
        if tvt_isk(c) {
            let v = tvt_kval(c) & m;
            if v == 0 {
                return 0;
            }
            cnt = tvt_k(v);
        } else {
            if sz != 8 {
                return tvx86_skip(TVX86_R_NARROW);
            }
            // x86 masks the count to 6 bits. tl0c leaves out the count
            // check only where the checker proved count <= 63, which the
            // source side assumes or decides: rather than fork here
            // (before the source could assume it), take the count as it
            // is and leave an obligation, count <= 63, that the path must
            // establish by its end (tvx86_post).
            let big = tvt_ult(tvt_k(63), c);
            let kn = tvp_known(big);
            if kn == 1 {
                cnt = tvt_and(c, tvt_k(63));
            } else {
                cnt = c;
                if kn == 2 {
                    tvx86_oblige(big);
                }
            }
            undef = 1;
        }
    }
    let r = 0;
    if o == TVX86_O_SHL {
        r = tvt_shl(x, cnt);
    } else if o == TVX86_O_SHR {
        r = tvt_shr(x, cnt);
    } else if o == TVX86_O_SAR {
        r = tvt_sar(x, cnt);
    } else if o == TVX86_O_ROL {
        r = tvt_rotl(x, cnt);
    } else {
        r = tvt_rotr(x, cnt);
    }
    r = tvx86_mask(r, sz);
    tvx86_wop(tvx86_dk, tvx86_dr, sz, r);
    if undef != 0 {
        tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, sz);
        tvx86_fcfk = 2;
        return 0;
    }
    if o == TVX86_O_ROL || o == TVX86_O_ROR {
        // rotates leave ZF and SF; CF is the bit rotated (not modelled)
        tvx86_fcfk = 2;
        return 0;
    }
    tvx86_setf(TVX86_F_RES, x, cnt, r, sz);
    tvx86_fcfk = 2;
    return 0;
}

// A real call to code offset t at the decoded instruction.
fn tvx86_call_ex(t: u64) -> u64 {
    let j = tvx86_fn_at(t);
    if j >= MAX_FN || j >= n_fl {
        // a runtime routine (tvx/intr.tl)
        return tvi_x86_rt(t);
    }
    let np = tvc_fn_np(j);
    if np > 64 {
        return tvx86_skip(TVX86_R_STACK);
    }
    let k = 0;
    if np >= 1 && np <= 3 {
        while k < np fuel 3 {
            tvc_arg(TVC_X86, tvx86_greg(wsub(wsub(np, 1), k), 8));
            k = k + 1;
        }
    } else {
        if tvx86_rs[4] == 0 {
            return tvx86_skip(TVX86_R_STACK);
        }
        let sp = tvx86_r[4];
        while k < np fuel 64 {
            let c = tvx86_cell(wadd(sp, wmul(8, wsub(wsub(np, 1), k))), 8);
            if c >= TVX86_FSN {
                return tvx86_skip(TVX86_R_STACK);
            }
            let v = tvx86_fget(c);
            if tvx86_eas != 0 {
                return tvx86_skip(TVX86_R_STACK);
            }
            tvc_arg(TVC_X86, v);
            k = k + 1;
        }
    }
    let res = tvc_eff_call(TVC_X86, j);
    tvx86_sreg(0, res);
    tvx86_sreg(1, tvc_havoc(TVC_X86));
    tvx86_sreg(2, tvc_havoc(TVC_X86));
    tvx86_sreg(6, tvc_havoc(TVC_X86));
    tvx86_sreg(7, tvc_havoc(TVC_X86));
    tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, 8);
    tvx86_fcfk = 2;
    if j < MAX_FN && rc_noret(fl_sym[j]) {
        tvc_out(TVC_X86, TVX86_NORET, res);
    }
    return 0;
}

// The decoded instruction at pc (the function's code a..b): its effect on
// the state; tvx86_next is where execution goes next.
fn tvx86_step(pc: u64, a: u64, b: u64) -> u64 {
    let o = tvx86_o;
    let sz = tvx86_sz;
    if o == TVX86_O_NOP {
        return 0;
    }
    if o == TVX86_O_MOV {
        if tvx86_sk == TVX86_K_REG && tvx86_sr == 4 && tvi_x86_call2(pc) {
            // call2's call (tvx/intr.tl)
            return 0;
        }
        if tvx86_sk == TVX86_K_REG && tvx86_rs[tvx86_sr & 15] != 0 {
            // mov rbp, rsp and mov rsp, rbp: stack addresses
            if sz == 8 && tvx86_dk == TVX86_K_REG {
                let d = tvx86_dr & 15;
                tvx86_r[d] = tvx86_r[tvx86_sr & 15];
                tvx86_rs[d] = 1;
                tvx86_lb[d] = 0;
                return 0;
            }
            return tvx86_skip(TVX86_R_STACK);
        }
        if sz == 2 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        let v = tvx86_rop(tvx86_sk, tvx86_sr, sz);
        return tvx86_wop(tvx86_dk, tvx86_dr, sz, v);
    }
    if o == TVX86_O_MOVZX {
        let v = 0;
        if tvx86_sk == TVX86_K_REG {
            v = tvx86_greg(tvx86_sr, tvx86_ssz);
        } else {
            v = tvx86_rmem(tvx86_ssz);
        }
        if sz == 2 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        return tvx86_sreg(tvx86_dr, v);
    }
    if o == TVX86_O_LEA {
        tvx86_ea();
        if tvx86_eas != 0 {
            if sz != 8 {
                return tvx86_skip(TVX86_R_STACK);
            }
            let d = tvx86_dr & 15;
            tvx86_r[d] = tvx86_eav;
            tvx86_rs[d] = 1;
            tvx86_lb[d] = 0;
            return 0;
        }
        if sz == 4 {
            return tvx86_sreg(tvx86_dr, tvt_zx32(tvx86_eav));
        }
        if sz != 8 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        return tvx86_sreg(tvx86_dr, tvx86_eav);
    }
    if o >= TVX86_O_ADD && o <= TVX86_O_TEST {
        return tvx86_alu_ex();
    }
    if o == TVX86_O_MUL {
        if sz != 8 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        let x = tvx86_greg(0, 8);
        let y = tvx86_rop(tvx86_dk, tvx86_dr, 8);
        tvx86_sreg(0, tvt_mul(x, y));
        tvx86_sreg(2, tvt_mulhi(x, y));
        tvx86_setf(TVX86_F_MUL, x, y, 0, 8);
        return 0;
    }
    if o == TVX86_O_IMUL {
        if sz != 8 && sz != 4 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        let x = 0;
        let y = 0;
        if tvx86_n3 != 0 {
            x = tvx86_rop(tvx86_sk, tvx86_sr, sz);
            y = tvt_k(tvx86_imm & tvx86_umax(sz));
        } else {
            x = tvx86_greg(tvx86_dr, sz);
            y = tvx86_rop(tvx86_sk, tvx86_sr, sz);
        }
        tvx86_sreg(tvx86_dr, tvx86_mask(tvt_mul(x, y), sz));
        tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, sz);
        tvx86_fcfk = 2;
        return 0;
    }
    if o == TVX86_O_DIV {
        if sz != 8 {
            return tvx86_skip(TVX86_R_DIV);
        }
        let hi = tvx86_greg(2, 8);
        if !tvt_isk(hi) || tvt_kval(hi) != 0 {
            return tvx86_skip(TVX86_R_DIV);
        }
        let x = tvx86_greg(0, 8);
        let y = tvx86_rop(tvx86_dk, tvx86_dr, 8);
        // dividing by 0 faults: the process ends, as at the trap
        if tvp_decide(tvt_eq(y, tvt_k(0))) != 0 {
            tvc_out(TVC_X86, TVO_TRAP, 0);
            return 0;
        }
        tvx86_sreg(0, tvt_udiv(x, y));
        tvx86_sreg(2, tvt_urem(x, y));
        tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, 8);
        tvx86_fcfk = 2;
        return 0;
    }
    if o == TVX86_O_NEG || o == TVX86_O_NOT {
        if sz == 2 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        let x = tvx86_rop(tvx86_dk, tvx86_dr, sz);
        if o == TVX86_O_NOT {
            return tvx86_wop(tvx86_dk, tvx86_dr, sz, tvx86_mask(tvt_not(x), sz));
        }
        let r = tvx86_mask(tvt_neg(x), sz);
        tvx86_wop(tvx86_dk, tvx86_dr, sz, r);
        tvx86_setf(TVX86_F_RES, x, 0, r, sz);
        tvx86_fcfk = 1;
        tvx86_fcf = tvt_notp(tvt_eq(x, tvt_k(0)));
        return 0;
    }
    if o == TVX86_O_INC || o == TVX86_O_DEC {
        if sz == 2 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        let x = tvx86_rop(tvx86_dk, tvx86_dr, sz);
        let r = 0;
        if o == TVX86_O_INC {
            r = tvx86_mask(tvt_add(x, tvt_k(1)), sz);
        } else {
            r = tvx86_mask(tvt_sub(x, tvt_k(1)), sz);
        }
        tvx86_wop(tvx86_dk, tvx86_dr, sz, r);
        // CF is left as it was
        let cf = tvx86_cf();
        tvx86_setf(TVX86_F_RES, x, 0, r, sz);
        if cf == TVX86_NOP {
            tvx86_fcfk = 2;
        } else {
            tvx86_fcfk = 1;
            tvx86_fcf = cf;
        }
        tvx86_f10 = tvx86_dk == TVX86_K_REG && tvx86_dr == 10;
        return 0;
    }
    if o >= TVX86_O_SHL && o <= TVX86_O_ROR {
        return tvx86_shift_ex();
    }
    if o == TVX86_O_BSWAP {
        if sz != 8 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        return tvx86_sreg(tvx86_dr, tvt_bswap(tvx86_greg(tvx86_dr, 8)));
    }
    if o == TVX86_O_BT {
        if sz != 8 {
            return tvx86_skip(TVX86_R_NARROW);
        }
        let x = tvx86_rop(tvx86_dk, tvx86_dr, 8);
        let i = tvx86_imm & 63;
        let cf = 0;
        if i == 63 {
            cf = tvt_uge(x, tvt_k(0x8000000000000000));
        } else {
            cf = tvt_notp(tvt_eq(tvt_and(x, tvt_k(1 << i)), tvt_k(0)));
        }
        tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, 8);
        tvx86_fcfk = 1;
        tvx86_fcf = cf;
        return 0;
    }
    if o == TVX86_O_STC {
        tvx86_fcfk = 1;
        tvx86_fcf = tvt_pk(1);
        return 0;
    }
    if o == TVX86_O_CMC {
        let cf = tvx86_cf();
        if cf == TVX86_NOP {
            return tvx86_skip(TVX86_R_FLAGS);
        }
        tvx86_fcfk = 1;
        tvx86_fcf = tvt_notp(cf);
        return 0;
    }
    if o == TVX86_O_SETCC {
        let p = tvx86_cond(tvx86_cc);
        if p == TVX86_NOP {
            return tvx86_skip(TVX86_R_FLAGS);
        }
        return tvx86_wop(tvx86_dk, tvx86_dr, 1, tvt_bool(p));
    }
    if o == TVX86_O_PUSH {
        if tvx86_rs[4] == 0 {
            return tvx86_skip(TVX86_R_STACK);
        }
        let v = 0;
        let s = 0;
        if tvx86_sk == TVX86_K_REG {
            let i = tvx86_sr & 15;
            v = tvx86_r[i];
            s = tvx86_rs[i];
        } else if tvx86_sk == TVX86_K_IMM {
            v = tvt_k(tvx86_imm);
        } else {
            v = tvx86_rmem(8);
        }
        let sp = wsub(tvx86_r[4], 8);
        let c = tvx86_cell(sp, 8);
        if c >= TVX86_FSN {
            return tvx86_skip(TVX86_R_STACK);
        }
        tvx86_r[4] = sp;
        return tvx86_fset(c, v, s);
    }
    if o == TVX86_O_POP {
        if tvx86_rs[4] == 0 || tvx86_dr == 4 {
            return tvx86_skip(TVX86_R_STACK);
        }
        let sp = tvx86_r[4];
        let c = tvx86_cell(sp, 8);
        if c >= TVX86_FSN {
            return tvx86_skip(TVX86_R_STACK);
        }
        let v = tvx86_fget(c);
        let d = tvx86_dr & 15;
        tvx86_r[d] = v;
        tvx86_rs[d] = tvx86_eas;
        tvx86_lb[d] = 0;
        tvx86_r[4] = wadd(sp, 8);
        return 0;
    }
    if o == TVX86_O_JCC {
        let p = tvx86_cond(tvx86_cc);
        if p == TVX86_NOP {
            return tvx86_skip(TVX86_R_FLAGS);
        }
        let t = tvx86_tgt;
        if t == tvc_trap_pos {
            if tvp_decide(p) != 0 {
                // the depth guard as tl0c emits it: cmp r10, K (K near
                // ASM_MAX_DEPTH) then ja or jae, a trap only for a depth
                // near the limit; any other trap on r10's flags is a trap
                if tvx86_f10 == 1 && ((tvx86_cc & 15) == 7 || (tvx86_cc & 15) == 3) {
                    tvc_out(TVC_X86, TVO_DTRAP, 0);
                } else {
                    tvc_out(TVC_X86, TVO_TRAP, 0);
                }
            }
            return 0;
        }
        if t <= pc {
            return tvx86_skip(TVX86_R_LOOP);
        }
        if t >= b || t < a {
            return tvx86_skip(TVX86_R_JUMP);
        }
        if tvp_decide(p) != 0 {
            tvx86_next = t;
        }
        return 0;
    }
    if o == TVX86_O_JMP {
        let t = tvx86_tgt;
        if t == tvc_trap_pos {
            tvc_out(TVC_X86, TVO_TRAP, 0);
            return 0;
        }
        if t <= pc {
            return tvx86_skip(TVX86_R_LOOP);
        }
        if t >= b || t < a {
            return tvx86_skip(TVX86_R_JUMP);
        }
        tvx86_next = t;
        return 0;
    }
    if o == TVX86_O_CALL {
        return tvx86_call_ex(tvx86_tgt);
    }
    if o == TVX86_O_RET {
        if tvx86_rs[4] == 0 || tvx86_r[4] != TVX86_SB {
            return tvx86_bad(TVX86_B_RSP);
        }
        let i = 3;
        while i < 16 fuel 16 {
            if i != 4 && i != 6 && i != 7 && (tvx86_rs[i] != 0 || tvx86_r[i] != tvx86_r0[i]) {
                tvx86_badreg = i;
                return tvx86_bad(TVX86_B_SAVED);
            }
            i = i + 1;
        }
        tvc_out(TVC_X86, TVO_RET, tvx86_greg(0, 8));
        return 0;
    }
    if o == TVX86_O_SYSCALL {
        let nr = tvx86_greg(0, 8);
        if tvt_isk(nr) && tvt_kval(nr) == 60 {
            tvc_out(TVC_X86, TVO_EXIT, tvx86_greg(7, 8));
            return 0;
        }
        // any other syscall (tvx/intr.tl)
        return tvi_x86_sys(nr);
    }
    if o == TVX86_O_UD2 {
        return tvx86_bad(TVX86_B_TRAPPC);
    }
    if o == TVX86_O_CALLR {
        return tvx86_skip(TVX86_R_CALL2);
    }
    if o == TVX86_O_VEC {
        return tvx86_skip(TVX86_R_VECTOR);
    }
    return tvx86_skip(TVX86_R_SYS);
}

// Run function i's code on the current path (tvx/path.tl decides each
// branch), from its entry to one outcome (tvc_out on side TVC_X86).
// Returns 0.
fn tvx86_run(i: u64) -> u64 {
    tvx86_init();
    if i >= MAX_FN || i >= n_fl {
        return tvx86_skip(TVX86_R_ENTRY);
    }
    let a = ic_fp0[i];
    let b = ic_fp1[i];
    let pc = tvx86_fpos[i];
    if b > ASM_CAP || pc < a || pc >= b {
        return tvx86_skip(TVX86_R_ENTRY);
    }
    tvx86_lim = b;
    tvx86_gen = wadd(tvx86_gen, 1);
    tvx86_nob = 0;
    tvx86_tron = 0;
    if tvx86_trace != 0 && tvx86_trace == i + 1 {
        tvx86_tron = 1;
        put('x');
        put('8');
        put('6');
        put(' ');
        tvx86_put_sym(fl_sym[i]);
        put('
');
    }
    let np = tvc_fn_np(i);
    tvx86_np = np;
    // the entry state: arguments 1..3 in rax, rcx, rdx (the last in rax),
    // the depth in r10, the caller's registers unknowns, rsp the entry
    // stack address
    let r = 0;
    while r < 16 fuel 16 {
        tvx86_r[r] = tvc_havoc(TVC_X86);
        tvx86_rs[r] = 0;
        tvx86_lb[r] = 0;
        r = r + 1;
    }
    if np >= 1 && np <= 3 {
        let k = 0;
        while k < np fuel 3 {
            tvx86_r[wsub(wsub(np, 1), k) & 15] = tvt_param(k);
            k = k + 1;
        }
    }
    tvx86_r[10] = tvt_depth0();
    tvx86_r[4] = TVX86_SB;
    tvx86_rs[4] = 1;
    r = 0;
    while r < 16 fuel 16 {
        tvx86_r0[r] = tvx86_r[r];
        r = r + 1;
    }
    tvx86_setf(TVX86_F_UNDEF, 0, 0, 0, 8);
    tvx86_fcfk = 2;
    let steps = 0;
    while steps < TVX86_STEPS fuel TVX86_STEPS {
        if tvc_done(TVC_X86) {
            return 0;
        }
        if tvc_full != 0 || tvt_ovf != 0 {
            return tvx86_skip(TVX86_R_FULL);
        }
        steps = steps + 1;
        if pc >= b {
            return tvx86_bad(TVX86_B_END);
        }
        let l = tvx86_dec(pc);
        if l == 0 || l > 15 {
            return tvx86_skip(TVX86_R_INSN);
        }
        tvx86_next = pc + l;
        tvx86_ninsn = wadd(tvx86_ninsn, 1);
        if tvx86_mpos != 0 && wadd(pc, 1) == tvx86_mpos {
            tvx86_mhit = 1;
        }
        tvx86_step(pc, a, b);
        if tvx86_tron != 0 {
            put(' ');
            put(' ');
            tvx86_put_hex(wsub(pc, a), 4);
            put(':');
            put(' ');
            tvx86_put_bytes(pc, l, b);
            put(' ');
            put('r');
            put('a');
            put('x');
            put('=');
            put_num(tvx86_r[0]);
            put(' ');
            put('c');
            put('f');
            put('=');
            put_num(tvx86_fcfk);
            put('/');
            put_num(tvx86_fk);
            put('
');
        }
        pc = tvx86_next;
    }
    if tvc_done(TVC_X86) {
        return 0;
    }
    return tvx86_skip(TVX86_R_STEPS);
}
