// x86dec.tl: the x86-64 instruction decoder shared by the compiler and the
// programs it builds. tl0c's @insns budgets (tl0c/cost.tl ic_seg) decode the
// code gen.tl emitted with it; crypto/jit_bound.tl decodes a JIT page the
// running program generated with the same code, so a generated page's
// instruction bound is computed the way a compiled function's is
// (docs/ARCHITECTURE.md, "Static instruction budgets").
//
// It keeps no globals (a program that links it gains no static data): its
// state and outputs are words of a block s of XD_SZ bytes the caller passes,
// word XD_W_<NAME> at s + 8 * XD_W_<NAME>, read with xd_get(s, XD_W_<NAME>).
// The bytes come from xd_byte(s, q), which each program defines for its own
// code: tl0c/cost.tl reads asm_code, crypto/jit_bound.tl the page whose
// address it keeps in its block. Positions are offsets into that code.
//
// API (after xd_set(s, XD_W_LIM, n), the end of the code: bytes at or past
// it read as 0; then l = xd_dec(s, p) for the instruction at p, its length
// 1 to 64; each word below is that instruction's):
//
//   K                  its class (TZ_K_*, below): what tl0c's machine
//                      description prices; TZ_K_UNK for a byte the decoder
//                      does not know (one instruction a byte: never fewer)
//   MEM, REG           the ModRM byte names memory; its reg field (3 bits)
//   REGOP              1 when the reg field extends the opcode (80-83 /n,
//                      ff /n, 0f ba /n ...), not a register
//   REGX, RM3          the reg field with the prefix's R bit (0..15), and
//                      for a register operand (mod 11) the r/m field with
//                      its B bit (0..15; XD_NONE when it names memory or
//                      there is no ModRM); vector registers for vector forms
//   OP, MAP, PP, VEX   the opcode byte, its map (0 one-byte, 1 0f, 2 0f38,
//                      3 0f3a; a VEX/EVEX map), the VEX/EVEX prefix field
//                      (0 none, 1 66, 2 f3, 3 f2), 1 VEX or 2 EVEX
//   VV                 a VEX/EVEX form's extra register operand (vvvv, 0..15;
//                      a general register for mulx, bzhi, sarx and the like),
//                      XD_NONE without one
//   WR                 1 when the instruction writes memory through an
//                      explicit operand: its ModRM r/m (mov and ALU stores,
//                      read-modify-write ALU and shift ops, setcc, xchg,
//                      cmpxchg/xadd, bts/btr/btc, shld/shrd, SSE/VEX/EVEX
//                      stores, extracts, compresses, scatters, kmov to
//                      memory, x87 forms conservatively), a moffs store
//                      (a2/a3) or a string op's destination (movs, stos:
//                      [rdi], rcx times with rep)
//   BASE               the memory operand's base register (0..15, rax ..
//                      r15), XD_RIP for rip-relative (the address p + l +
//                      DISP), XD_NONE for none (absolute: DISP, plus the
//                      index times the scale when there is one)
//   IDX, SCALE         its index register (0..15; 0..31, a vector register,
//                      under VSIB: VSIB 1) or XD_NONE, and the scale (1, 2,
//                      4, 8)
//   DISP               its displacement sign-extended to 64 bits (a moffs
//                      store's absolute address)
//   DSC                1 when DISP is an EVEX disp8 the hardware scales by
//                      the operand's tuple size (not decoded here)
//   STK                1 when it writes the stack implicitly (push, call,
//                      enter)
//   REP                a rep (f3) or repne (f2) prefix
//   BR, TGT            control flow (XD_BR_*): a jcc, loop or jrcxz (rel),
//                      jmp rel, call rel, ret, call r/m (call2's call
//                      through a register), jmp r/m; for the rel forms the
//                      target position (p + length + rel, wrapping)
//
// A memory operand is the instruction's when MEM is 1 (or WR with a moffs or
// string store); WR is 0 for an instruction that only reads it. The tables
// cover what tl0c and its JITs emit and the common stores past that; an
// instruction they do not cover reads as a load.

// ---- instruction classes: every instruction xd_dec decodes is in one;
// tl0c/target_zen4.tl prices them ----
const TZ_K_ALU = 0;      // add sub and or xor cmp test inc dec neg not, mov between registers, setcc, cmov
const TZ_K_LEA = 1;
const TZ_K_SHIFT = 2;    // shl shr sar rol ror bswap
const TZ_K_LOAD = 3;     // mov, movzx, movsx from memory
const TZ_K_STORE = 4;    // mov to memory
const TZ_K_LDOP = 5;     // an ALU op with a memory operand (a load and an op, or read-modify-write)
const TZ_K_JCC = 6;
const TZ_K_JMP = 7;
const TZ_K_CALL = 8;
const TZ_K_RET = 9;
const TZ_K_MUL = 10;     // imul, mul, mulx
const TZ_K_DIV = 11;     // div, idiv
const TZ_K_VEC = 12;     // SSE, VEX and EVEX forms
const TZ_K_SYS = 13;     // syscall
const TZ_K_PUSH = 14;
const TZ_K_POP = 15;
const TZ_K_ICALL = 16;   // call through a register or memory (call2)
const TZ_K_NOP = 17;     // nop, ud2, prefetch
const TZ_K_STR = 18;     // a rep string op (one instruction, rcx steps)
const TZ_K_UNK = 19;     // a byte the decoder does not know (one instruction each)

const XD_RIP = 16;
const XD_NONE = 255;
const XD_BR_JCC = 1;
const XD_BR_JMP = 2;
const XD_BR_CALL = 3;
const XD_BR_RET = 4;
const XD_BR_ICALL = 5;
const XD_BR_IJMP = 6;

// The block's words (XD_SZ bytes: 32 words, these first).
const XD_SZ = 256;
const XD_W_P0 = 0;
const XD_W_LIM = 1;
const XD_W_K = 2;
const XD_W_MEM = 3;
const XD_W_REG = 4;
const XD_W_REGX = 5;
const XD_W_REGOP = 6;
const XD_W_RM3 = 7;
const XD_W_OP = 8;
const XD_W_MAP = 9;
const XD_W_PP = 10;
const XD_W_VEX = 11;
const XD_W_VV = 12;
const XD_W_WR = 13;
const XD_W_BASE = 14;
const XD_W_IDX = 15;
const XD_W_SCALE = 16;
const XD_W_DISP = 17;
const XD_W_DSC = 18;
const XD_W_VSIB = 19;
const XD_W_STK = 20;
const XD_W_REP = 21;
const XD_W_BR = 22;
const XD_W_TGT = 23;
const XD_W_XB = 24;
const XD_W_XR = 25;
const XD_W_XX = 26;
const XD_W_XV = 27;
const XD_W_EV = 28;
const XD_W_USER = 29;            // 29 .. 31: the program's (xd_byte reads them)

// XB, XR, XX, XV, EV: the register-extension bits of the prefix (REX, VEX
// or EVEX) the ModRM decode reads: B (base / r/m), R (reg), X (index), V' (a
// VSIB index's bit 4), and whether it is EVEX (its disp8 is scaled).

// Word w of the decoder's block s (0 past its 32 words).
@total @span(s, XD_SZ) fn xd_get(s: u64, w: u64) -> u64 {
    if w >= 32 {
        return 0;
    }
    return load64(s + 8 * w);
}

// Sets word w of the decoder's block s (the caller sets XD_W_LIM; nothing
// past its 32 words).
@total @span(s, XD_SZ) fn xd_set(s: u64, w: u64, v: u64) -> u64 {
    if w < 32 {
        store64(s + 8 * w, v);
    }
    return 0;
}

// The byte at offset o of the instruction being decoded (0 past the code).
@total @span(s, XD_SZ) fn xd_at(s: u64, o: u64) -> u64 {
    let p0 = load64(s + 8 * XD_W_P0);
    if p0 >= 18446744073709551552 || o > 64 {
        return 0;
    }
    let q = p0 + o;
    if q >= load64(s + 8 * XD_W_LIM) {
        return 0;
    }
    return xd_byte(s, q) & 255;
}

// n (at most 8) bytes at offset o, little-endian.
@total @span(s, XD_SZ) @pre(n <= 8) fn xd_le(s: u64, o: u64, n: u64) -> u64 {
    if o > 64 {
        return 0;
    }
    let v = 0;
    let i = n;
    while i > 0 fuel 8 {
        i = i - 1;
        v = (v << 8) | xd_at(s, o + i);
    }
    return v;
}

// x sign-extended from n bytes (1 or 4) to 64 bits.
@total fn xd_sext(x: u64, n: u64) -> u64 {
    if n == 1 {
        let b = x & 255;
        if b >= 128 {
            return b | 18446744073709551360;
        }
        return b;
    }
    if n == 4 {
        let d = x & 4294967295;
        if d >= 2147483648 {
            return d | 18446744069414584320;
        }
        return d;
    }
    return x;
}

// The ModRM byte at offset o and what follows it (SIB, displacement): its
// length; sets MEM and REG, and the memory operand (BASE, IDX,
// SCALE, DISP, DSC) from the extension bits XB, XX, XV.
@total @span(s, XD_SZ) fn xd_modrm(s: u64, o: u64) -> u64 {
    if o > 32 {
        return 1;
    }
    let m = xd_at(s, o);
    let md = m >> 6;
    let rm = m & 7;
    store64(s + 8 * XD_W_REG, (m >> 3) & 7);
    store64(s + 8 * XD_W_REGX, load64(s + 8 * XD_W_REG) | (load64(s + 8 * XD_W_XR) << 3));
    store64(s + 8 * XD_W_MEM, md != 3);
    if md == 3 {
        store64(s + 8 * XD_W_RM3, rm | (load64(s + 8 * XD_W_XB) << 3));
        return 1;
    }
    let n = 1;
    store64(s + 8 * XD_W_BASE, rm | (load64(s + 8 * XD_W_XB) << 3));
    if rm == 4 {
        n = 2;
        let sib = xd_at(s, o + 1);
        store64(s + 8 * XD_W_SCALE, 1 << (sib >> 6));
        let ix = ((sib >> 3) & 7) | (load64(s + 8 * XD_W_XX) << 3);
        if load64(s + 8 * XD_W_VSIB) {
            store64(s + 8 * XD_W_IDX, ix | (load64(s + 8 * XD_W_XV) << 4));
        } else if ix != 4 {
            store64(s + 8 * XD_W_IDX, ix);
        }
        store64(s + 8 * XD_W_BASE, (sib & 7) | (load64(s + 8 * XD_W_XB) << 3));
        if md == 0 && (sib & 7) == 5 {
            n = 6;
            store64(s + 8 * XD_W_BASE, XD_NONE);
            store64(s + 8 * XD_W_DISP, xd_sext(xd_le(s, o + 2, 4), 4));
        }
    } else if md == 0 && rm == 5 {
        n = 5;
        store64(s + 8 * XD_W_BASE, XD_RIP);
        store64(s + 8 * XD_W_DISP, xd_sext(xd_le(s, o + 1, 4), 4));
    }
    if md == 1 {
        store64(s + 8 * XD_W_DISP, xd_sext(xd_at(s, o + n), 1));
        store64(s + 8 * XD_W_DSC, load64(s + 8 * XD_W_EV));
        n = n + 1;
    } else if md == 2 {
        store64(s + 8 * XD_W_DISP, xd_sext(xd_le(s, o + n, 4), 4));
        n = n + 4;
    }
    return n;
}

// Whether a map 1 (0f) opcode b takes an imm8 (also under VEX and EVEX).
@total fn xd_imm8_0f(b: u64) -> u64 {
    return (b >= 0x70 && b <= 0x73) || b == 0xa4 || b == 0xac || b == 0xba || b == 0xc2 || b == 0xc4 || b == 0xc5 || b == 0xc6;
}

// A legacy prefix byte.
@total fn xd_prefix(b: u64) -> u64 {
    return b == 0x66 || b == 0x67 || b == 0xf0 || b == 0xf2 || b == 0xf3 || b == 0x2e || b == 0x36 || b == 0x3e || b == 0x26 || b == 0x64 || b == 0x65;
}

// Whether the one-byte opcode op (ModRM reg field r) writes its r/m
// operand.
@total fn xd_wr1(op: u64, r: u64) -> u64 {
    if op < 0x40 {
        return (op & 7) <= 1 && (op >> 3) != 7;
    }
    if op >= 0x80 && op <= 0x83 {
        return r != 7;
    }
    if op == 0xf6 || op == 0xf7 {
        return r == 2 || r == 3;
    }
    if op == 0xfe || op == 0xff {
        return r <= 1;
    }
    return op == 0x86 || op == 0x87 || op == 0x88 || op == 0x89 || op == 0x8c || op == 0x8f || op == 0xc0 || op == 0xc1 || (op >= 0xd0 && op <= 0xd3) || op == 0xc6 || op == 0xc7 || (op >= 0xd8 && op <= 0xdf);
}

// Whether the 0f opcode b (ModRM reg field r; f3 prefix f3) writes its
// r/m operand.
@total fn xd_wr2(b: u64, r: u64, f3: u64) -> u64 {
    if b == 0xba {
        return r >= 5;
    }
    if b == 0xc7 {
        return r == 1;
    }
    if b == 0xae {
        return r != 1 && r != 2 && r != 5;
    }
    if b == 0x00 {
        return r <= 1;
    }
    if b == 0x01 {
        return r <= 1 || r == 4;
    }
    if b == 0x7e {
        return f3 == 0;
    }
    return (b >= 0x90 && b <= 0x9f) || b == 0xab || b == 0xb3 || b == 0xbb || b == 0xa4 || b == 0xa5 || b == 0xac || b == 0xad || b == 0xb0 || b == 0xb1 || b == 0xc0 || b == 0xc1 || b == 0x11 || b == 0x13 || b == 0x17 || b == 0x29 || b == 0x2b || b == 0x7f || b == 0xe7 || b == 0xc3 || b == 0xd6;
}

// Whether a VEX (ev 0) or EVEX (ev 1) opcode c in map m with prefix pp (0
// none, 1 66, 2 f3, 3 f2) writes its r/m operand.
@total fn xd_wrv(m: u64, c: u64, pp: u64, ev: u64) -> u64 {
    if m == 1 {
        if c == 0x7f {
            return pp != 0;
        }
        if c == 0x7e || c == 0xd6 {
            return pp == 1;
        }
        if c == 0x91 {
            return ev == 0;
        }
        return c == 0x11 || c == 0x13 || c == 0x17 || c == 0x29 || c == 0x2b || c == 0xe7;
    }
    if m == 2 {
        if ev == 0 {
            return c == 0x2e || c == 0x2f || c == 0x8e;
        }
        if pp == 2 && ((c >= 0x10 && c <= 0x15) || (c >= 0x20 && c <= 0x25) || (c >= 0x30 && c <= 0x35)) {
            return 1;
        }
        return c == 0x63 || c == 0x8a || c == 0x8b || (c >= 0xa0 && c <= 0xa3);
    }
    if m == 3 {
        return (c >= 0x14 && c <= 0x17) || c == 0x19 || c == 0x1b || c == 0x1d || c == 0x39 || c == 0x3b;
    }
    return 0;
}

// The instruction at code position p (below LIM): its length (1 to 64),
// its class in K and its operands (the API above). Covers the
// general-purpose one-byte and 0f maps, 0f38 and 0f3a, VEX and EVEX: what
// tl0c and its JITs emit; anything else is one byte of class TZ_K_UNK (one
// instruction a byte: never fewer).
@total @span(s, XD_SZ) fn xd_dec(s: u64, p: u64) -> u64 {
    store64(s + 8 * XD_W_P0, p);
    store64(s + 8 * XD_W_K, TZ_K_UNK);
    store64(s + 8 * XD_W_MEM, 0);
    store64(s + 8 * XD_W_REG, 0);
    store64(s + 8 * XD_W_WR, 0);
    store64(s + 8 * XD_W_BASE, XD_NONE);
    store64(s + 8 * XD_W_IDX, XD_NONE);
    store64(s + 8 * XD_W_SCALE, 1);
    store64(s + 8 * XD_W_DISP, 0);
    store64(s + 8 * XD_W_DSC, 0);
    store64(s + 8 * XD_W_VSIB, 0);
    store64(s + 8 * XD_W_STK, 0);
    store64(s + 8 * XD_W_REP, 0);
    store64(s + 8 * XD_W_BR, 0);
    store64(s + 8 * XD_W_TGT, 0);
    store64(s + 8 * XD_W_XB, 0);
    store64(s + 8 * XD_W_XR, 0);
    store64(s + 8 * XD_W_XX, 0);
    store64(s + 8 * XD_W_XV, 0);
    store64(s + 8 * XD_W_EV, 0);
    store64(s + 8 * XD_W_REGX, XD_NONE);
    store64(s + 8 * XD_W_REGOP, 0);
    store64(s + 8 * XD_W_RM3, XD_NONE);
    store64(s + 8 * XD_W_OP, 0);
    store64(s + 8 * XD_W_MAP, 0);
    store64(s + 8 * XD_W_PP, 0);
    store64(s + 8 * XD_W_VEX, 0);
    store64(s + 8 * XD_W_VV, XD_NONE);
    let i = 0;
    let osz = 0;
    let rep = 0;
    let f3 = 0;
    while i < 14 && xd_prefix(xd_at(s, i)) fuel 14 {
        let b = xd_at(s, i);
        if b == 0x66 {
            osz = 1;
        } else if b == 0xf2 || b == 0xf3 {
            rep = 1;
            f3 = b == 0xf3;
        }
        i = i + 1;
    }
    if i > 14 {
        return 1;
    }
    store64(s + 8 * XD_W_REP, rep);
    let o = i;
    let rexw = 0;
    let b0 = xd_at(s, o);
    if b0 >= 0x40 && b0 <= 0x4f {
        rexw = (b0 >> 3) & 1;
        store64(s + 8 * XD_W_XR, (b0 >> 2) & 1);
        store64(s + 8 * XD_W_XX, (b0 >> 1) & 1);
        store64(s + 8 * XD_W_XB, b0 & 1);
        o = o + 1;
    }
    let op = xd_at(s, o);
    o = o + 1;
    let k = TZ_K_ALU;
    let mr = 0;
    let imm = 0;
    // 1 a mov that loads with memory (else a register move), 2 one that stores
    let mv = 0;
    // which table says whether the r/m operand is written: 1 the one-byte
    // map's, 2 the 0f map's (opcode b2), 3 VEX/EVEX (map vm, opcode vc,
    // prefix vp), 4 always (0f38 movbe store, 0f3a extracts)
    let wk = 0;
    let b2 = 0;
    let vm = 0;
    let vc = 0;
    let vp = 0;
    if op == 0x0f {
        let b = xd_at(s, o);
        o = o + 1;
        b2 = b;
        if b == 0x38 {
            let c = xd_at(s, o);
            o = o + 1;
            mr = 1;
            k = TZ_K_VEC;
            if c >= 0xf0 {
                // movbe, crc32, adcx/adox
                k = TZ_K_ALU;
            }
            if c == 0xf1 && rep == 0 {
                wk = 4;
            }
        } else if b == 0x3a {
            let c = xd_at(s, o);
            o = o + 1;
            mr = 1;
            imm = 1;
            k = TZ_K_VEC;
            if c >= 0x14 && c <= 0x17 {
                wk = 4;
            }
        } else if b >= 0x80 && b <= 0x8f {
            imm = 4;
            k = TZ_K_JCC;
            store64(s + 8 * XD_W_BR, XD_BR_JCC);
        } else if b == 0x05 {
            k = TZ_K_SYS;
        } else if b == 0x0b {
            k = TZ_K_NOP;
        } else if b == 0x31 || b == 0xa2 || b == 0x06 || b == 0x07 || b == 0x08 || b == 0x09 || b == 0x0e || b == 0x30 || b == 0x32 || b == 0x33 || b == 0x34 || b == 0x35 || b == 0x37 || b == 0x77 || b == 0xa0 || b == 0xa1 || b == 0xa8 || b == 0xa9 || b == 0xaa {
            k = TZ_K_ALU;
            if b == 0xa0 || b == 0xa8 {
                store64(s + 8 * XD_W_STK, 1);
            }
        } else if b >= 0xc8 && b <= 0xcf {
            k = TZ_K_SHIFT;
        } else {
            mr = 1;
            wk = 2;
            if xd_imm8_0f(b) {
                imm = 1;
            }
            if b == 0xaf {
                k = TZ_K_MUL;
            } else if b == 0x18 || b == 0x1f || b == 0x0d || b == 0xae {
                k = TZ_K_NOP;
            } else if b == 0xb6 || b == 0xb7 || b == 0xbe || b == 0xbf {
                mv = 1;
            } else if b == 0xa4 || b == 0xa5 || b == 0xac || b == 0xad {
                k = TZ_K_SHIFT;
            } else if (b >= 0x40 && b <= 0x4f) || (b >= 0x90 && b <= 0x9f) || b == 0xa3 || b == 0xab || b == 0xb3 || b == 0xbb || b == 0xbc || b == 0xbd || b == 0xb0 || b == 0xb1 || b == 0xc0 || b == 0xc1 || b == 0xb8 || b == 0xba || b == 0xc7 {
                k = TZ_K_ALU;
            } else {
                k = TZ_K_VEC;
            }
        }
    } else if op == 0xc5 {
        // VEX2: map 0f
        vp = xd_at(s, o) & 3;
        store64(s + 8 * XD_W_XR, ((xd_at(s, o) >> 7) & 1) ^ 1);
        store64(s + 8 * XD_W_VV, ((xd_at(s, o) >> 3) & 15) ^ 15);
        o = o + 1;
        let c = xd_at(s, o);
        o = o + 1;
        // vzeroupper and vzeroall (77) have no ModRM
        mr = c != 0x77;
        k = TZ_K_VEC;
        if xd_imm8_0f(c) {
            imm = 1;
        }
        wk = 3;
        vm = 1;
        vc = c;
    } else if op == 0xc4 || op == 0x62 {
        // VEX3 (two payload bytes) or EVEX (three): the map in the first
        let m = xd_at(s, o);
        store64(s + 8 * XD_W_XR, ((m >> 7) & 1) ^ 1);
        store64(s + 8 * XD_W_XX, ((m >> 6) & 1) ^ 1);
        store64(s + 8 * XD_W_XB, ((m >> 5) & 1) ^ 1);
        vp = xd_at(s, o + 1) & 3;
        store64(s + 8 * XD_W_VV, ((xd_at(s, o + 1) >> 3) & 15) ^ 15);
        if op == 0xc4 {
            m = m & 31;
            o = o + 2;
        } else {
            store64(s + 8 * XD_W_EV, 1);
            store64(s + 8 * XD_W_XV, ((xd_at(s, o + 2) >> 3) & 1) ^ 1);
            m = m & 7;
            o = o + 3;
        }
        let c = xd_at(s, o);
        o = o + 1;
        mr = op == 0x62 || m != 1 || c != 0x77;
        k = TZ_K_VEC;
        if m == 3 || (m == 1 && xd_imm8_0f(c)) {
            imm = 1;
        }
        if op == 0xc4 && m == 2 && c == 0xf6 {
            k = TZ_K_MUL;
        } else if op == 0xc4 && m == 2 && (c == 0xf5 || c == 0xf7) {
            k = TZ_K_SHIFT;
        } else if op == 0xc4 && m == 2 && (c == 0xf2 || c == 0xf3) {
            k = TZ_K_ALU;
        } else if op == 0xc4 && m == 3 && c == 0xf0 {
            k = TZ_K_SHIFT;
        }
        wk = 3;
        vm = m;
        vc = c;
        if m == 2 && vp == 1 && ((c >= 0x90 && c <= 0x93) || (c >= 0xa0 && c <= 0xa3)) {
            store64(s + 8 * XD_W_VSIB, 1);
        }
    } else if op < 0x40 {
        let lo = op & 7;
        if lo <= 3 {
            mr = 1;
            wk = 1;
        } else if lo == 4 {
            imm = 1;
        } else if lo == 5 {
            imm = 4;
            if osz {
                imm = 2;
            }
        } else {
            k = TZ_K_UNK;
        }
    } else if op >= 0x50 && op <= 0x57 {
        k = TZ_K_PUSH;
        store64(s + 8 * XD_W_STK, 1);
    } else if op >= 0x58 && op <= 0x5f {
        k = TZ_K_POP;
    } else if op == 0x63 {
        mr = 1;
        mv = 1;
    } else if op == 0x68 || op == 0x6a {
        k = TZ_K_PUSH;
        store64(s + 8 * XD_W_STK, 1);
        imm = 4;
        if op == 0x6a {
            imm = 1;
        }
    } else if op == 0x69 || op == 0x6b {
        mr = 1;
        k = TZ_K_MUL;
        imm = 1;
        if op == 0x69 {
            imm = 4;
            if osz {
                imm = 2;
            }
        }
    } else if op >= 0x70 && op <= 0x7f {
        imm = 1;
        k = TZ_K_JCC;
        store64(s + 8 * XD_W_BR, XD_BR_JCC);
    } else if op == 0x80 || op == 0x83 {
        mr = 1;
        imm = 1;
        wk = 1;
    } else if op == 0x81 {
        mr = 1;
        imm = 4;
        if osz {
            imm = 2;
        }
        wk = 1;
    } else if op >= 0x84 && op <= 0x87 {
        mr = 1;
        wk = 1;
    } else if op == 0x88 || op == 0x89 {
        mr = 1;
        mv = 2;
        wk = 1;
    } else if op == 0x8a || op == 0x8b {
        mr = 1;
        mv = 1;
    } else if op == 0x8c || op == 0x8e {
        mr = 1;
        wk = 1;
    } else if op == 0x8d {
        mr = 1;
        k = TZ_K_LEA;
    } else if op == 0x8f {
        mr = 1;
        k = TZ_K_POP;
        wk = 1;
    } else if op == 0x90 {
        k = TZ_K_NOP;
    } else if op == 0x9c {
        k = TZ_K_PUSH;
        store64(s + 8 * XD_W_STK, 1);
    } else if op == 0x9d {
        k = TZ_K_POP;
    } else if op >= 0x91 && op <= 0x9f {
        k = TZ_K_ALU;
    } else if op >= 0xa0 && op <= 0xa3 {
        imm = 8;
        k = TZ_K_LOAD;
        if op >= 0xa2 {
            k = TZ_K_STORE;
            store64(s + 8 * XD_W_WR, 1);
        }
    } else if (op >= 0xa4 && op <= 0xa7) || (op >= 0xaa && op <= 0xaf) {
        k = TZ_K_STR;
        if rep == 0 {
            k = TZ_K_LDOP;
        }
        if op == 0xa4 || op == 0xa5 || op == 0xaa || op == 0xab {
            store64(s + 8 * XD_W_WR, 1);
            store64(s + 8 * XD_W_BASE, 7);
        }
    } else if op == 0xa8 {
        imm = 1;
    } else if op == 0xa9 {
        imm = 4;
        if osz {
            imm = 2;
        }
    } else if op >= 0xb0 && op <= 0xb7 {
        imm = 1;
    } else if op >= 0xb8 && op <= 0xbf {
        imm = 4;
        if rexw {
            imm = 8;
        } else if osz {
            imm = 2;
        }
    } else if op == 0xc0 || op == 0xc1 {
        mr = 1;
        imm = 1;
        k = TZ_K_SHIFT;
        wk = 1;
    } else if op == 0xc2 || op == 0xca {
        imm = 2;
        k = TZ_K_RET;
        store64(s + 8 * XD_W_BR, XD_BR_RET);
    } else if op == 0xc3 || op == 0xcb {
        k = TZ_K_RET;
        store64(s + 8 * XD_W_BR, XD_BR_RET);
    } else if op == 0xc6 {
        mr = 1;
        imm = 1;
        mv = 2;
        wk = 1;
    } else if op == 0xc7 {
        mr = 1;
        imm = 4;
        if osz {
            imm = 2;
        }
        mv = 2;
        wk = 1;
    } else if op == 0xc8 {
        imm = 3;
        store64(s + 8 * XD_W_STK, 1);
    } else if op == 0xc9 {
        k = TZ_K_POP;
    } else if op == 0xcc {
        k = TZ_K_NOP;
    } else if op == 0xcd {
        imm = 1;
        k = TZ_K_SYS;
    } else if op >= 0xd0 && op <= 0xd3 {
        mr = 1;
        k = TZ_K_SHIFT;
        wk = 1;
    } else if op >= 0xd8 && op <= 0xdf {
        mr = 1;
        k = TZ_K_VEC;
        wk = 1;
    } else if op >= 0xe0 && op <= 0xe3 {
        imm = 1;
        k = TZ_K_JCC;
        store64(s + 8 * XD_W_BR, XD_BR_JCC);
    } else if op >= 0xe4 && op <= 0xe7 {
        imm = 1;
    } else if op == 0xe8 {
        imm = 4;
        k = TZ_K_CALL;
        store64(s + 8 * XD_W_BR, XD_BR_CALL);
        store64(s + 8 * XD_W_STK, 1);
    } else if op == 0xe9 {
        imm = 4;
        k = TZ_K_JMP;
        store64(s + 8 * XD_W_BR, XD_BR_JMP);
    } else if op == 0xeb {
        imm = 1;
        k = TZ_K_JMP;
        store64(s + 8 * XD_W_BR, XD_BR_JMP);
    } else if op == 0xf4 {
        k = TZ_K_NOP;
    } else if op == 0xf6 || op == 0xf7 || op == 0xfe || op == 0xff {
        mr = 1;
        wk = 1;
    } else if op == 0xf5 || (op >= 0xf8 && op <= 0xfd) {
        k = TZ_K_ALU;
    } else {
        k = TZ_K_UNK;
    }
    store64(s + 8 * XD_W_OP, op);
    if op == 0x0f || wk == 3 {
        let g = vc;
        if op == 0x0f {
            g = b2;
        }
        store64(s + 8 * XD_W_REGOP, (vm <= 1) && (g == 0x00 || g == 0x01 || (g >= 0x18 && g <= 0x1f) || (g >= 0x71 && g <= 0x73) || g == 0xae || g == 0xb9 || g == 0xba || g == 0xc7));
        if wk == 3 && vm == 2 && (vc == 0xf3 || (vc >= 0xc6 && vc <= 0xc7)) {
            store64(s + 8 * XD_W_REGOP, 1);
        }
    } else {
        store64(s + 8 * XD_W_REGOP, (op >= 0x80 && op <= 0x83) || op == 0x8f || op == 0xc0 || op == 0xc1 || op == 0xc6 || op == 0xc7 || (op >= 0xd0 && op <= 0xd3) || (op >= 0xd8 && op <= 0xdf) || op == 0xf6 || op == 0xf7 || op == 0xfe || op == 0xff);
    }
    if op == 0x0f {
        store64(s + 8 * XD_W_OP, b2);
        store64(s + 8 * XD_W_MAP, 1);
        if b2 == 0x38 || b2 == 0x3a {
            store64(s + 8 * XD_W_MAP, 2 + (b2 == 0x3a));
            store64(s + 8 * XD_W_OP, xd_at(s, o - 1));
        }
    } else if wk == 3 {
        store64(s + 8 * XD_W_OP, vc);
        store64(s + 8 * XD_W_MAP, vm);
        store64(s + 8 * XD_W_PP, vp);
        store64(s + 8 * XD_W_VEX, 1 + (op == 0x62));
    }
    if k == TZ_K_UNK {
        store64(s + 8 * XD_W_K, TZ_K_UNK);
        store64(s + 8 * XD_W_WR, 0);
        store64(s + 8 * XD_W_BASE, XD_NONE);
        store64(s + 8 * XD_W_STK, 0);
        store64(s + 8 * XD_W_BR, 0);
        return 1;
    }
    let ml = 0;
    if mr {
        ml = xd_modrm(s, o);
    }
    if ml > 6 {
        ml = 6;
    }
    let r = load64(s + 8 * XD_W_REG);
    if op == 0xf6 || op == 0xf7 {
        if r <= 1 {
            imm = 1;
            if op == 0xf7 {
                imm = 4;
                if osz {
                    imm = 2;
                }
            }
        } else if r == 4 || r == 5 {
            k = TZ_K_MUL;
        } else if r >= 6 {
            k = TZ_K_DIV;
        }
    } else if op == 0xff {
        if r == 2 || r == 3 {
            k = TZ_K_ICALL;
            store64(s + 8 * XD_W_BR, XD_BR_ICALL);
            store64(s + 8 * XD_W_STK, 1);
        } else if r == 4 || r == 5 {
            k = TZ_K_JMP;
            store64(s + 8 * XD_W_BR, XD_BR_IJMP);
        } else if r == 6 {
            k = TZ_K_PUSH;
            store64(s + 8 * XD_W_STK, 1);
        }
    }
    if mr && load64(s + 8 * XD_W_MEM) {
        if mv == 1 {
            k = TZ_K_LOAD;
        } else if mv == 2 {
            k = TZ_K_STORE;
        } else if k == TZ_K_ALU || k == TZ_K_SHIFT {
            k = TZ_K_LDOP;
        }
        if wk == 1 {
            store64(s + 8 * XD_W_WR, xd_wr1(op, r));
        } else if wk == 2 {
            store64(s + 8 * XD_W_WR, xd_wr2(b2, r, f3));
        } else if wk == 3 {
            store64(s + 8 * XD_W_WR, xd_wrv(vm, vc, vp, load64(s + 8 * XD_W_EV)));
        } else if wk == 4 {
            store64(s + 8 * XD_W_WR, 1);
        }
    } else if mr {
        store64(s + 8 * XD_W_BASE, XD_NONE);
        store64(s + 8 * XD_W_IDX, XD_NONE);
    }
    store64(s + 8 * XD_W_K, k);
    let n = o + ml + imm;
    if n == 0 {
        return 1;
    }
    if n > 64 {
        return 64;
    }
    if load64(s + 8 * XD_W_BR) == XD_BR_JCC || load64(s + 8 * XD_W_BR) == XD_BR_JMP || load64(s + 8 * XD_W_BR) == XD_BR_CALL {
        let w = 4;
        if imm == 1 {
            w = 1;
        }
        if n >= imm {
            store64(s + 8 * XD_W_TGT, wadd(p, wadd(n, xd_sext(xd_le(s, n - imm, w), w))));
        }
    }
    if op >= 0xa2 && op <= 0xa3 && o <= 64 {
        store64(s + 8 * XD_W_DISP, xd_le(s, o, 8));
    }
    return n;
}
@kinds("x86 decode tables: compares its TZ_ instruction kinds as numbers (part of tlc, which declares no enum)");
