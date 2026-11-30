// tl-exec word.tl: 256-bit EVM words (see abi.tl). A word is four u64
// limbs, little-endian, at an arena address. Every function reads all of
// its sources before it writes its destination, so a destination may alias
// any source. Products use 32-bit halves (tl0's * traps on overflow);
// division is Knuth's algorithm D over 32-bit digits (Hacker's Delight
// divmnu), shared by DIV, MOD, ADDMOD (257-bit) and MULMOD (512-bit).

@deterministic;

const W_M32 = 4294967295;
const W_B32 = 4294967296;
const W_ONES = 18446744073709551615;

// Scratch region (bytes): T0 0, T1 32, T2 64, T3 96 (temporary words),
// P 128 (8-limb product), DU 192 (18 digits), DV 336 (8), DUN 400 (18),
// DVN 544 (8), DQ 608 (17), DR 744 (8). Digits are u64 cells < 2^32.
const W_T1 = 32;
const W_T2 = 64;
const W_T3 = 96;
const W_P = 128;
const W_DU = 192;
const W_DV = 336;
const W_DUN = 400;
const W_DVN = 544;
const W_DQ = 608;
const W_DR = 744;

@range(140737488355328) var w_scr: u64;
var w_c: u64;

// Scratch cells (u64 index into w_scr, 128 cells): P 16, DU 24, DV 42,
// DUN 50, DVN 68, DQ 76, DR 93 (the byte offsets above over 8).
const W_CP = 16;
const W_CDU = 24;
const W_CDV = 42;
const W_CDUN = 50;
const W_CDVN = 68;
const W_CDQ = 76;
const W_CDR = 93;

// Limb i of a word and cell c of the scratch; tiny, so tlc inlines them.
@span(a, 32) @pre(i < 4) fn w_ld(a: u64, i: u64) -> u64 {
    return load64(a + 8 * i);
}
@span(d, 32) @pre(i < 4) fn w_st(d: u64, i: u64, v: u64) -> u64 {
    store64(d + 8 * i, v);
    return 0;
}
@trusted("raw load: w_init allocates w_scr with 128 cells") @pre(c < 128) fn w_sg(c: u64) -> u64 {
    return load64(w_scr + 8 * c);
}
@trusted("raw store: w_init allocates w_scr with 128 cells") @pre(c < 128) fn w_ss(c: u64, v: u64) -> u64 {
    store64(w_scr + 8 * c, v);
    return 0;
}

// Init phase (exec_init): the 1 KB division / multiplication scratch.
fn w_init() -> u64 {
    if w_scr == 0 {
        w_scr = arena_alloc(1024);
    }
    return 0;
}

// The scratch's 1024 bytes as a span for the word functions that use it.
@span(return, 1024) fn w_s() -> u64 {
    if w_scr == 0 { rt_fatal(99); return 0; }
    return w_scr;
}

fn w_new() -> u64 {
    return arena_alloc(32);
}

@trusted("passes its 32-byte word cell") fn w_store4(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    return w_store4_s(d, l0, l1, l2, l3);
}

@span(d, 32) fn w_store4_s(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    store64(d, l0);
    store64(d + 8, l1);
    store64(d + 16, l2);
    store64(d + 24, l3);
    return 0;
}

@total fn w_zero(d: u64) -> u64 {
    return w_store4(d, 0, 0, 0, 0);
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_copy(d: u64, a: u64) -> u64 {
    return vcopy(d, a, 32);
}

@total fn w_set64(d: u64, v: u64) -> u64 {
    return w_store4(d, v, 0, 0, 0);
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_low64(a: u64) -> u64 {
    return load64(a);
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_fits64(a: u64) -> u64 {
    return viszero(a + 8, 24);
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_is_zero(a: u64) -> u64 {
    return viszero(a, 32);
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_eq(a: u64, b: u64) -> u64 {
    return veq(a, b, 32);
}

@trusted("passes its two 32-byte word cells") fn w_lt(a: u64, b: u64) -> u64 {
    return w_lt_s(a, b);
}

@span(a, 32, b, 32) fn w_lt_s(a: u64, b: u64) -> u64 {
    let k = 4;
    while k > 0 fuel 4 {
        k = k - 1;
        let x = load64(a + 8 * k);
        let y = load64(b + 8 * k);
        if x < y {
            return 1;
        }
        if x > y {
            return 0;
        }
    }
    return 0;
}

@total fn w_gt(a: u64, b: u64) -> u64 {
    return w_lt(b, a);
}

@trusted("passes its two 32-byte word cells") fn w_slt(a: u64, b: u64) -> u64 {
    return w_slt_s(a, b);
}

@span(a, 32, b, 32) fn w_slt_s(a: u64, b: u64) -> u64 {
    let sa = load64(a + 24) >> 63;
    let sb = load64(b + 24) >> 63;
    if sa != sb {
        return sa;
    }
    return w_lt_s(a, b);
}

@total fn w_sgt(a: u64, b: u64) -> u64 {
    return w_slt(b, a);
}

// d = a + b mod 2^256; returns the carry out.
@trusted("passes its three 32-byte word cells") fn w_add_c(d: u64, a: u64, b: u64) -> u64 {
    return w_add_c_s(d, a, b);
}

@zero_alloc(strict) @span(d, 32, a, 32, b, 32) fn w_add_c_s(d: u64, a: u64, b: u64) -> u64 {
    let a0 = load64(a);
    let a1 = load64(a + 8);
    let a2 = load64(a + 16);
    let a3 = load64(a + 24);
    let b0 = load64(b);
    let b1 = load64(b + 8);
    let b2 = load64(b + 16);
    let b3 = load64(b + 24);
    let r0 = wadd(a0, b0);
    let c = r0 < a0;
    let s1 = wadd(a1, b1);
    let c1 = s1 < a1;
    let r1 = wadd(s1, c);
    c = c1 | (r1 < s1);
    let s2 = wadd(a2, b2);
    let c2 = s2 < a2;
    let r2 = wadd(s2, c);
    c = c2 | (r2 < s2);
    let s3 = wadd(a3, b3);
    let c3 = s3 < a3;
    let r3 = wadd(s3, c);
    c = c3 | (r3 < s3);
    w_store4(d, r0, r1, r2, r3);
    return c;
}

@total fn w_add(d: u64, a: u64, b: u64) -> u64 {
    w_add_c(d, a, b);
    return 0;
}

@trusted("passes its three 32-byte word cells") fn w_sub(d: u64, a: u64, b: u64) -> u64 {
    return w_sub_s(d, a, b);
}

@zero_alloc(strict) @span(d, 32, a, 32, b, 32) fn w_sub_s(d: u64, a: u64, b: u64) -> u64 {
    let a0 = load64(a);
    let a1 = load64(a + 8);
    let a2 = load64(a + 16);
    let a3 = load64(a + 24);
    let b0 = load64(b);
    let b1 = load64(b + 8);
    let b2 = load64(b + 16);
    let b3 = load64(b + 24);
    let r0 = wsub(a0, b0);
    let w = a0 < b0;
    let s1 = wsub(a1, b1);
    let w1 = a1 < b1;
    let r1 = wsub(s1, w);
    w = w1 | (s1 < w);
    let s2 = wsub(a2, b2);
    let w2 = a2 < b2;
    let r2 = wsub(s2, w);
    w = w2 | (s2 < w);
    let s3 = wsub(a3, b3);
    let r3 = wsub(s3, w);
    return w_store4(d, r0, r1, r2, r3);
}

// d = 0 - a mod 2^256.
fn w_neg(d: u64, a: u64) -> u64 {
    return w_neg_s(d, a);
}

@span(d, 32, a, 32) fn w_neg_s(d: u64, a: u64) -> u64 {
    let l0 = load64(a);
    let l1 = load64(a + 8);
    let l2 = load64(a + 16);
    let l3 = load64(a + 24);
    let r0 = wsub(0, l0);
    let w = l0 != 0;
    let r1 = wsub(wsub(0, l1), w);
    w = (l1 | w) != 0;
    let r2 = wsub(wsub(0, l2), w);
    w = (l2 | w) != 0;
    let r3 = wsub(wsub(0, l3), w);
    return w_store4(d, r0, r1, r2, r3);
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_and(d: u64, a: u64, b: u64) -> u64 {
    return w_store4(d, load64(a) & load64(b), load64(a + 8) & load64(b + 8),
        load64(a + 16) & load64(b + 16), load64(a + 24) & load64(b + 24));
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_or(d: u64, a: u64, b: u64) -> u64 {
    return w_store4(d, load64(a) | load64(b), load64(a + 8) | load64(b + 8),
        load64(a + 16) | load64(b + 16), load64(a + 24) | load64(b + 24));
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_xor(d: u64, a: u64, b: u64) -> u64 {
    return w_store4(d, load64(a) ^ load64(b), load64(a + 8) ^ load64(b + 8),
        load64(a + 16) ^ load64(b + 16), load64(a + 24) ^ load64(b + 24));
}

@trusted("raw limb access: its word arguments are 32-byte cells") fn w_not(d: u64, a: u64) -> u64 {
    return w_store4(d, load64(a) ^ W_ONES, load64(a + 8) ^ W_ONES,
        load64(a + 16) ^ W_ONES, load64(a + 24) ^ W_ONES);
}

// a * b: returns the low 64 bits, the high 64 bits go to w_c.
@total fn w_mul64(a: u64, b: u64) -> u64 {
    let a0 = a & W_M32;
    let a1 = a >> 32;
    let b0 = b & W_M32;
    let b1 = b >> 32;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 32) + (p01 & W_M32) + (p10 & W_M32);
    w_c = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return (p00 & W_M32) | (mid << 32);
}

// The product a * b into the scratch P: all 8 limbs when full is 1, else
// only the low 4 (mod 2^256). Returns P's address.
@trusted("passes w_scr (128 cells) and the caller's two WORDs (32 bytes each)") fn w_mulp(a: u64, b: u64, full: u64) -> u64 {
    w_mulp_s(w_scr, a, b, full);
    return w_scr + W_P;
}

// w_mulp over spans: the WORDs at a and b and the scratch cells at s.
@span(s, 1024, a, 32, b, 32) fn w_mulp_s(s: u64, a: u64, b: u64, full: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        store64(s + (i << 3) + W_P, 0);
        i = i + 1;
    }
    i = 0;
    while i < 4 fuel 4 {
        let ai = load64(a + (i << 3));
        let lim = 4;
        if full == 0 {
            lim = 4 - i;
        }
        if ai != 0 {
            let carry = 0;
            let j = 0;
            while j < lim fuel 4 {
                let lo = w_mul64(ai, load64(b + (j << 3)));
                let hi = w_c;
                let q = s + ((i + j) << 3) + W_P;
                let s1 = wadd(load64(q), lo);
                let c1 = s1 < lo;
                let s2 = wadd(s1, carry);
                let c2 = s2 < carry;
                store64(q, s2);
                carry = wadd(wadd(hi, c1), c2);
                j = j + 1;
            }
            if full != 0 {
                store64(s + ((i + 4) << 3) + W_P, carry);
            }
        }
        i = i + 1;
    }
    return 0;
}

// d = a * b mod 2^256, straight-line over 32-bit digits (generated): column
// k sums the low halves of the digit products a_i b_j with i + j = k and
// the high halves of those with i + j = k - 1, then carries propagate.
@zero_alloc(strict) @total @span(d, 32, a, 32, b, 32) fn w_mul(d: u64, a: u64, b: u64) -> u64 {
    let x0 = w_ld(a, 0);
    let x1 = w_ld(a, 1);
    let x2 = w_ld(a, 2);
    let x3 = w_ld(a, 3);
    let a0 = x0 & W_M32;
    let a1 = x0 >> 32;
    let a2 = x1 & W_M32;
    let a3 = x1 >> 32;
    let a4 = x2 & W_M32;
    let a5 = x2 >> 32;
    let a6 = x3 & W_M32;
    let a7 = x3 >> 32;
    let y0 = w_ld(b, 0);
    let y1 = w_ld(b, 1);
    let y2 = w_ld(b, 2);
    let y3 = w_ld(b, 3);
    let b0 = y0 & W_M32;
    let b1 = y0 >> 32;
    let b2 = y1 & W_M32;
    let b3 = y1 >> 32;
    let b4 = y2 & W_M32;
    let b5 = y2 >> 32;
    let b6 = y3 & W_M32;
    let b7 = y3 >> 32;
    let l0 = 0;
    let l1 = 0;
    let l2 = 0;
    let l3 = 0;
    let l4 = 0;
    let l5 = 0;
    let l6 = 0;
    let l7 = 0;
    let h1 = 0;
    let h2 = 0;
    let h3 = 0;
    let h4 = 0;
    let h5 = 0;
    let h6 = 0;
    let h7 = 0;
    let p = 0;
    p = a0 * b0;
    l0 = l0 + (p & W_M32);
    h1 = h1 + (p >> 32);
    p = a0 * b1;
    l1 = l1 + (p & W_M32);
    h2 = h2 + (p >> 32);
    p = a0 * b2;
    l2 = l2 + (p & W_M32);
    h3 = h3 + (p >> 32);
    p = a0 * b3;
    l3 = l3 + (p & W_M32);
    h4 = h4 + (p >> 32);
    p = a0 * b4;
    l4 = l4 + (p & W_M32);
    h5 = h5 + (p >> 32);
    p = a0 * b5;
    l5 = l5 + (p & W_M32);
    h6 = h6 + (p >> 32);
    p = a0 * b6;
    l6 = l6 + (p & W_M32);
    h7 = h7 + (p >> 32);
    p = a0 * b7;
    l7 = l7 + (p & W_M32);
    p = a1 * b0;
    l1 = l1 + (p & W_M32);
    h2 = h2 + (p >> 32);
    p = a1 * b1;
    l2 = l2 + (p & W_M32);
    h3 = h3 + (p >> 32);
    p = a1 * b2;
    l3 = l3 + (p & W_M32);
    h4 = h4 + (p >> 32);
    p = a1 * b3;
    l4 = l4 + (p & W_M32);
    h5 = h5 + (p >> 32);
    p = a1 * b4;
    l5 = l5 + (p & W_M32);
    h6 = h6 + (p >> 32);
    p = a1 * b5;
    l6 = l6 + (p & W_M32);
    h7 = h7 + (p >> 32);
    p = a1 * b6;
    l7 = l7 + (p & W_M32);
    p = a2 * b0;
    l2 = l2 + (p & W_M32);
    h3 = h3 + (p >> 32);
    p = a2 * b1;
    l3 = l3 + (p & W_M32);
    h4 = h4 + (p >> 32);
    p = a2 * b2;
    l4 = l4 + (p & W_M32);
    h5 = h5 + (p >> 32);
    p = a2 * b3;
    l5 = l5 + (p & W_M32);
    h6 = h6 + (p >> 32);
    p = a2 * b4;
    l6 = l6 + (p & W_M32);
    h7 = h7 + (p >> 32);
    p = a2 * b5;
    l7 = l7 + (p & W_M32);
    p = a3 * b0;
    l3 = l3 + (p & W_M32);
    h4 = h4 + (p >> 32);
    p = a3 * b1;
    l4 = l4 + (p & W_M32);
    h5 = h5 + (p >> 32);
    p = a3 * b2;
    l5 = l5 + (p & W_M32);
    h6 = h6 + (p >> 32);
    p = a3 * b3;
    l6 = l6 + (p & W_M32);
    h7 = h7 + (p >> 32);
    p = a3 * b4;
    l7 = l7 + (p & W_M32);
    p = a4 * b0;
    l4 = l4 + (p & W_M32);
    h5 = h5 + (p >> 32);
    p = a4 * b1;
    l5 = l5 + (p & W_M32);
    h6 = h6 + (p >> 32);
    p = a4 * b2;
    l6 = l6 + (p & W_M32);
    h7 = h7 + (p >> 32);
    p = a4 * b3;
    l7 = l7 + (p & W_M32);
    p = a5 * b0;
    l5 = l5 + (p & W_M32);
    h6 = h6 + (p >> 32);
    p = a5 * b1;
    l6 = l6 + (p & W_M32);
    h7 = h7 + (p >> 32);
    p = a5 * b2;
    l7 = l7 + (p & W_M32);
    p = a6 * b0;
    l6 = l6 + (p & W_M32);
    h7 = h7 + (p >> 32);
    p = a6 * b1;
    l7 = l7 + (p & W_M32);
    p = a7 * b0;
    l7 = l7 + (p & W_M32);
    let t = l0;
    let r0 = t & W_M32;
    t = (t >> 32) + l1 + h1;
    let r1 = t & W_M32;
    t = (t >> 32) + l2 + h2;
    let r2 = t & W_M32;
    t = (t >> 32) + l3 + h3;
    let r3 = t & W_M32;
    t = (t >> 32) + l4 + h4;
    let r4 = t & W_M32;
    t = (t >> 32) + l5 + h5;
    let r5 = t & W_M32;
    t = (t >> 32) + l6 + h6;
    let r6 = t & W_M32;
    t = (t >> 32) + l7 + h7;
    let r7 = t & W_M32;
    return w_store4(d, r0 | (r1 << 32), r2 | (r3 << 32), r4 | (r5 << 32), r6 | (r7 << 32));
}

// ---- digits (base 2^32) and Knuth D ----

// The 8 digits of word a at scratch cell cb.
@total @span(a, 32) @pre(cb <= 120) fn w_todig(cb: u64, a: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        let l = w_ld(a, k);
        w_ss(cb + 2 * k, l & W_M32);
        w_ss(cb + 2 * k + 1, l >> 32);
        k = k + 1;
    }
    return 0;
}

// d = the word of the 8 digits at scratch cell cb.
@total @pre(cb <= 120) fn w_fromdig(d: u64, cb: u64) -> u64 {
    return w_store4(d, w_sg(cb) | (w_sg(cb + 1) << 32), w_sg(cb + 2) | (w_sg(cb + 3) << 32),
        w_sg(cb + 4) | (w_sg(cb + 5) << 32), w_sg(cb + 6) | (w_sg(cb + 7) << 32));
}

// Number of significant digits among the first cnt at scratch cell cb.
@total @pre(cb >= 1 && cb <= 100 && cnt <= 18) fn w_dlen(cb: u64, cnt: u64) -> u64 {
    let c = 0;
    while c < cnt fuel 18 {
        let i = cnt - c;
        if w_sg(cb + i - 1) != 0 {
            return i;
        }
        c = c + 1;
    }
    return 0;
}

@total @pre(cb <= 100 && cnt <= 18) fn w_zerodig(cb: u64, cnt: u64) -> u64 {
    let i = 0;
    while i < cnt fuel 18 {
        w_ss(cb + i, 0);
        i = i + 1;
    }
    return 0;
}

// Leading zeros of a non-zero 32-bit x (the counts are distinct bits).
@total fn w_nlz32(x: u64) -> u64 {
    let v = x;
    let n = 0;
    if v < 65536 {
        n = n | 16;
        v = v << 16;
    }
    if v < 16777216 {
        n = n | 8;
        v = v << 8;
    }
    if v < 268435456 {
        n = n | 4;
        v = v << 4;
    }
    if v < 1073741824 {
        n = n | 2;
        v = v << 2;
    }
    if v < 2147483648 {
        n = n | 1;
    }
    return n;
}

// Leading zeros of a 64-bit x (64 for 0).
@total fn w_clz64(x: u64) -> u64 {
    if x == 0 {
        return 64;
    }
    if (x >> 32) == 0 {
        return 32 | w_nlz32(x);
    }
    return w_nlz32(x >> 32);
}

// DU holds m digits, DV n digits (m >= n >= 1, DV[n-1] != 0). Writes the
// quotient to DQ (17 digits) and the remainder to DR (8 digits); w_divcore_s
// does the work over a span of the scratch cells. Digits are below 2^32, so the
// wadd, wsub and wmul on them never wrap where Knuth bounds the values.
@trusted("w_init allocates w_scr with 128 cells (1024 bytes)") @pre(m <= 18 && n >= 1 && n <= 8 && n <= m) fn w_divcore(m: u64, n: u64) -> u64 {
    return w_divcore_s(w_scr, m, n);
}

// w_divcore_s for a one-digit divisor: short division of DU by DV[0].
@span(s, 1024) @pre(m <= 18 && m >= 1) fn w_div1_s(s: u64, m: u64) -> u64 {
    let v0 = load64(s + W_DV);
    if v0 == 0 {
        return 0;
    }
    let k = 0;
    let m1 = m - 1;
    let t = 0;
    while t <= m1 fuel 18 {
        let j = m1 - t;
        let num = (k << 32) | load64(s + (j << 3) + W_DU);
        let qq = num / v0;
        store64(s + (j << 3) + W_DQ, qq);
        k = wsub(num, wmul(qq, v0));
        t = t + 1;
    }
    store64(s + W_DR, k);
    return 0;
}

@zero_alloc(strict) @span(s, 1024) @pre(m <= 18 && n >= 1 && n <= 8 && n <= m) fn w_divcore_s(s: u64, m: u64, n: u64) -> u64 {
    w_zerodig(W_CDQ, 17);
    w_zerodig(W_CDR, 8);
    if n == 1 {
        return w_div1_s(s, m);
    }
    let sh = w_nlz32(load64(s + ((n - 1) << 3) + W_DV));
    let rs = 32 - sh;
    let i = 1;
    while i < n fuel 8 {
        store64(s + (i << 3) + W_DVN, ((load64(s + (i << 3) + W_DV) << sh) & W_M32) | (load64(s + ((i - 1) << 3) + W_DV) >> rs));
        i = i + 1;
    }
    store64(s + W_DVN, (load64(s + W_DV) << sh) & W_M32);
    store64(s + (m << 3) + W_DUN, load64(s + ((m - 1) << 3) + W_DU) >> rs);
    i = 1;
    while i < m fuel 18 {
        store64(s + (i << 3) + W_DUN, ((load64(s + (i << 3) + W_DU) << sh) & W_M32) | (load64(s + ((i - 1) << 3) + W_DU) >> rs));
        i = i + 1;
    }
    store64(s + W_DUN, (load64(s + W_DU) << sh) & W_M32);
    let vtop = load64(s + ((n - 1) << 3) + W_DVN);
    if vtop == 0 {
        return 0;
    }
    let vsec = load64(s + ((n - 2) << 3) + W_DVN);
    let c1 = m - n;
    let t = 0;
    while t <= c1 fuel 18 {
        let j = c1 - t;
        let num = (load64(s + ((j + n) << 3) + W_DUN) << 32) | load64(s + ((j + n - 1) << 3) + W_DUN);
        let qhat = num / vtop;
        let rhat = wsub(num, wmul(qhat, vtop));
        let u2 = load64(s + ((j + n - 2) << 3) + W_DUN);
        if qhat > W_M32 || wmul(qhat, vsec) > ((rhat << 32) | u2) {
            qhat = wsub(qhat, 1);
            rhat = wadd(rhat, vtop);
            if rhat <= W_M32 {
                if qhat > W_M32 || wmul(qhat, vsec) > ((rhat << 32) | u2) {
                    qhat = wsub(qhat, 1);
                }
            }
        }
        let carry = 0;
        let bw = 0;
        i = 0;
        while i < n fuel 8 {
            let p = wadd(wmul(qhat, load64(s + (i << 3) + W_DVN)), carry);
            carry = p >> 32;
            p = wadd(p & W_M32, bw);
            let xa = s + ((i + j) << 3) + W_DUN;
            let x = load64(xa);
            if x >= p {
                store64(xa, x - p);
                bw = 0;
            } else {
                store64(xa, wsub(wadd(x, W_B32), p));
                bw = 1;
            }
            i = i + 1;
        }
        let sub2 = wadd(carry, bw);
        let x2 = load64(s + ((j + n) << 3) + W_DUN);
        let negf = 0;
        if x2 >= sub2 {
            store64(s + ((j + n) << 3) + W_DUN, x2 - sub2);
        } else {
            store64(s + ((j + n) << 3) + W_DUN, wsub(wadd(x2, W_B32), sub2) & W_M32);
            negf = 1;
        }
        if negf != 0 {
            qhat = wsub(qhat, 1);
            let c = 0;
            i = 0;
            while i < n fuel 8 {
                let s2 = wadd(wadd(load64(s + ((i + j) << 3) + W_DUN), load64(s + (i << 3) + W_DVN)), c);
                store64(s + ((i + j) << 3) + W_DUN, s2 & W_M32);
                c = s2 >> 32;
                i = i + 1;
            }
            store64(s + ((j + n) << 3) + W_DUN, wadd(load64(s + ((j + n) << 3) + W_DUN), c) & W_M32);
        }
        store64(s + (j << 3) + W_DQ, qhat);
        t = t + 1;
    }
    i = 0;
    while i < n fuel 8 {
        store64(s + (i << 3) + W_DR, (load64(s + (i << 3) + W_DUN) >> sh) | ((load64(s + ((i + 1) << 3) + W_DUN) << rs) & W_M32));
        i = i + 1;
    }
    return 0;
}

// a / b and a % b into DQ and DR (b != 0); returns 1 when b is zero.
@halts("unreviewed") fn w_udivmod(a: u64, b: u64) -> u64 {
    w_todig(W_CDU, a);
    w_todig(W_CDV, b);
    let n = w_dlen(W_CDV, 8);
    if n < 1 {
        return 1;
    }
    let m = w_dlen(W_CDU, 8);
    if n > 8 || m > 8 {
        rt_fatal(99); return 0;
    }
    if m < n {
        w_zerodig(W_CDQ, 17);
        let i = 0;
        while i < 8 fuel 8 {
            w_ss(W_CDR + i, w_sg(W_CDU + i));
            i = i + 1;
        }
        return 0;
    }
    w_divcore(m, n);
    return 0;
}

@total @span(d, 32, a, 32, b, 32) fn w_div(d: u64, a: u64, b: u64) -> u64 {
    if w_fits64(a) != 0 && w_fits64(b) != 0 {
        let bv = w_ld(b, 0);
        if bv == 0 {
            return w_zero(d);
        }
        return w_set64(d, w_ld(a, 0) / bv);
    }
    if w_udivmod(a, b) != 0 {
        return w_zero(d);
    }
    return w_fromdig(d, W_CDQ);
}

@total @span(d, 32, a, 32, b, 32) fn w_mod(d: u64, a: u64, b: u64) -> u64 {
    if w_fits64(a) != 0 && w_fits64(b) != 0 {
        let bv = w_ld(b, 0);
        if bv == 0 {
            return w_zero(d);
        }
        return w_set64(d, w_ld(a, 0) % bv);
    }
    if w_udivmod(a, b) != 0 {
        return w_zero(d);
    }
    return w_fromdig(d, W_CDR);
}

@total @span(d, 32, a, 32, b, 32) fn w_sdiv(d: u64, a: u64, b: u64) -> u64 {
    return w_sdiv_s(w_s(), d, a, b);
}
@total @span(s, 1024, d, 32, a, 32, b, 32) fn w_sdiv_s(s: u64, d: u64, a: u64, b: u64) -> u64 {
    let sa = w_ld(a, 3) >> 63;
    let sb = w_ld(b, 3) >> 63;
    let ta = s + W_T1;
    let tb = s + W_T2;
    if sa != 0 {
        w_neg(ta, a);
    } else {
        w_copy(ta, a);
    }
    if sb != 0 {
        w_neg(tb, b);
    } else {
        w_copy(tb, b);
    }
    w_div(d, ta, tb);
    if sa != sb {
        w_neg(d, d);
    }
    return 0;
}

@total @span(d, 32, a, 32, b, 32) fn w_smod(d: u64, a: u64, b: u64) -> u64 {
    return w_smod_s(w_s(), d, a, b);
}
@total @span(s, 1024, d, 32, a, 32, b, 32) fn w_smod_s(s: u64, d: u64, a: u64, b: u64) -> u64 {
    let sa = w_ld(a, 3) >> 63;
    let sb = w_ld(b, 3) >> 63;
    let ta = s + W_T1;
    let tb = s + W_T2;
    if sa != 0 {
        w_neg(ta, a);
    } else {
        w_copy(ta, a);
    }
    if sb != 0 {
        w_neg(tb, b);
    } else {
        w_copy(tb, b);
    }
    w_mod(d, ta, tb);
    if sa != 0 {
        w_neg(d, d);
    }
    return 0;
}

// d = (DU's first mmax digits) mod (DV's 8 digits); 0 when DV is zero.
@halts("unreviewed") @pre(mmax <= 18) fn w_modfin(d: u64, mmax: u64) -> u64 {
    let n = w_dlen(W_CDV, 8);
    if n < 1 {
        return w_zero(d);
    }
    let m = w_dlen(W_CDU, mmax);
    if n > 8 || m > 18 {
        rt_fatal(99); return 0;
    }
    if m < n {
        return w_fromdig(d, W_CDU);
    }
    w_divcore(m, n);
    return w_fromdig(d, W_CDR);
}

@total @span(d, 32, a, 32, b, 32, n, 32) fn w_addmod(d: u64, a: u64, b: u64, n: u64) -> u64 {
    return w_addmod_s(w_s(), d, a, b, n);
}
@total @span(s, 1024, d, 32, a, 32, b, 32, n, 32) fn w_addmod_s(s: u64, d: u64, a: u64, b: u64, n: u64) -> u64 {
    let c = w_add_c(s, a, b);
    w_todig(W_CDU, s);
    w_ss(W_CDU + 8, c);
    w_todig(W_CDV, n);
    return w_modfin(d, 9);
}

@span(d, 32, a, 32, b, 32, n, 32) fn w_mulmod(d: u64, a: u64, b: u64, n: u64) -> u64 {
    return w_mulmod_s(w_s(), d, a, b, n);
}
@span(s, 1024, d, 32, a, 32, b, 32, n, 32) fn w_mulmod_s(s: u64, d: u64, a: u64, b: u64, n: u64) -> u64 {
    w_mulp(a, b, 1);
    let p = s + W_P;
    w_todig(W_CDU, p);
    w_todig(W_CDU + 8, p + 32);
    w_todig(W_CDV, n);
    return w_modfin(d, 16);
}

// Number of significant bits of a.
@total @span(a, 32) fn w_bitlen(a: u64) -> u64 {
    let c = 0;
    while c < 4 fuel 4 {
        let k = 4 - c;
        let l = w_ld(a, k - 1);
        if l != 0 {
            return 64 * k - (w_clz64(l) & 63);
        }
        c = c + 1;
    }
    return 0;
}

@total @span(d, 32, base, 32, e, 32) fn w_exp(d: u64, base: u64, e: u64) -> u64 {
    return w_exp_s(w_s(), d, base, e);
}
@halts("unreviewed") @span(s, 1024, d, 32, base, 32, e, 32) fn w_exp_s(s: u64, d: u64, base: u64, e: u64) -> u64 {
    let r = s + W_T1;
    let b = s + W_T2;
    let x = s + W_T3;
    w_copy(b, base);
    w_copy(x, e);
    w_set64(r, 1);
    let nb = w_bitlen(x);
    if nb > 256 {
        rt_fatal(99); return 0;
    }
    let i = 0;
    while i < nb fuel 256 {
        if ((w_ld(x, i >> 6) >> (i % 64)) & 1) != 0 {
            w_mul(r, r, b);
        }
        if i + 1 < nb {
            w_mul(b, b, b);
        }
        i = i + 1;
    }
    return w_copy(d, r);
}

@total @span(d, 32, b, 32, x, 32) fn w_signext(d: u64, b: u64, x: u64) -> u64 {
    if w_fits64(b) == 0 {
        return w_copy(d, x);
    }
    let bv = w_ld(b, 0);
    if bv >= 31 {
        return w_copy(d, x);
    }
    let bit = 8 * bv + 7;
    let k = bit >> 6;
    let pos = bit % 64;
    let mask = W_ONES;
    if pos < 63 {
        mask = W_ONES >> (63 - pos);
    }
    let xk = w_ld(x, k);
    let sign = (xk >> pos) & 1;
    let fill = 0;
    if sign != 0 {
        fill = W_ONES;
    }
    let i = 0;
    while i < 4 fuel 4 {
        if i == k {
            w_st(d, i, (xk & mask) | (fill & (mask ^ W_ONES)));
        } else if i > k {
            w_st(d, i, fill);
        } else if d != x {
            w_st(d, i, w_ld(x, i));
        }
        i = i + 1;
    }
    return 0;
}

@total @span(d, 32, i, 32, x, 32) fn w_byte(d: u64, i: u64, x: u64) -> u64 {
    if w_fits64(i) == 0 {
        return w_zero(d);
    }
    let iv = w_ld(i, 0);
    if iv >= 32 {
        return w_zero(d);
    }
    let idx = 31 - iv;
    let v = (w_ld(x, idx >> 3) >> ((idx % 8) * 8)) & 255;
    return w_set64(d, v);
}

@total fn w_pick(l0: u64, l1: u64, l2: u64, l3: u64, fill: u64, i: u64) -> u64 {
    if i == 0 {
        return l0;
    }
    if i == 1 {
        return l1;
    }
    if i == 2 {
        return l2;
    }
    if i == 3 {
        return l3;
    }
    return fill;
}

@zero_alloc(strict) @total @span(d, 32, shift, 32, v, 32) fn w_shl(d: u64, shift: u64, v: u64) -> u64 {
    if w_fits64(shift) == 0 {
        return w_zero(d);
    }
    let sv = w_ld(shift, 0);
    if sv >= 256 {
        return w_zero(d);
    }
    let q = sv >> 6;
    let r = sv % 64;
    let l0 = w_ld(v, 0);
    let l1 = w_ld(v, 1);
    let l2 = w_ld(v, 2);
    let l3 = w_ld(v, 3);
    let k = 0;
    while k < 4 fuel 4 {
        let x = 0;
        if k >= q {
            let dq = k - q;
            x = w_pick(l0, l1, l2, l3, 0, dq) << r;
            if r > 0 && dq > 0 {
                x = x | (w_pick(l0, l1, l2, l3, 0, dq - 1) >> (64 - r));
            }
        }
        w_st(d, k, x);
        k = k + 1;
    }
    return 0;
}

// Logical (fill 0) or arithmetic (fill all ones) right shift.
@zero_alloc(strict) @total @span(d, 32, shift, 32, v, 32) fn w_shr_fill(d: u64, shift: u64, v: u64, fill: u64) -> u64 {
    if w_fits64(shift) == 0 {
        return w_store4(d, fill, fill, fill, fill);
    }
    let sv = w_ld(shift, 0);
    if sv >= 256 {
        return w_store4(d, fill, fill, fill, fill);
    }
    let q = sv >> 6;
    let r = sv % 64;
    let l0 = w_ld(v, 0);
    let l1 = w_ld(v, 1);
    let l2 = w_ld(v, 2);
    let l3 = w_ld(v, 3);
    let k = 0;
    while k < 4 fuel 4 {
        let x = w_pick(l0, l1, l2, l3, fill, k + q) >> r;
        if r > 0 {
            x = x | (w_pick(l0, l1, l2, l3, fill, k + q + 1) << (64 - r));
        }
        w_st(d, k, x);
        k = k + 1;
    }
    return 0;
}

@total @span(d, 32, shift, 32, v, 32) fn w_shr(d: u64, shift: u64, v: u64) -> u64 {
    return w_shr_fill(d, shift, v, 0);
}

@total @span(d, 32, shift, 32, v, 32) fn w_sar(d: u64, shift: u64, v: u64) -> u64 {
    let fill = 0;
    if (w_ld(v, 3) >> 63) != 0 {
        fill = W_ONES;
    }
    return w_shr_fill(d, shift, v, fill);
}

@halts("unreviewed") @span(d, 32, a, 32) fn w_clz(d: u64, a: u64) -> u64 {
    let bl = w_bitlen(a);
    if bl > 256 {
        rt_fatal(99); return 0;
    }
    return w_set64(d, 256 - bl);
}

// Byte-reverses a u64 (big-endian load/store with load64/store64).
@total fn w_bswap(x: u64) -> u64 {
    return bswap(x);
}

// The low r (< 8) bytes of x.
@pre(r < 8) fn w_lowbytes(x: u64, r: u64) -> u64 {
    return x & ((1 << (8 * r)) - 1);
}

// d = the n (1..32) big-endian bytes ending at address e; reads up to 7
// bytes before e - n (callers pad their buffers).
@trusted("passes the 32 bytes ending at e, which callers pad, and the 32-byte cell d") fn w_push_be(d: u64, e: u64, n: u64) -> u64 {
    return w_push_be_s(d, wsub(e, 32), n);
}

// p = e - 32: the limb k of the result is the 8 bytes at p + 24 - 8k.
@span(d, 32, p, 32) fn w_push_be_s(d: u64, p: u64, n: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        let v = 0;
        let o = 8 * k;
        let r = 0;
        if n > o {
            r = n - o;
        }
        if r >= 8 {
            v = w_bswap(load64(p + 24 - o));
        } else if r > 0 {
            v = w_lowbytes(w_bswap(load64(p + 24 - o)), r);
        }
        store64(d + 8 * k, v);
        k = k + 1;
    }
    return 0;
}

// d = the 32 big-endian bytes at p.
// (w_bswap written out: too long for tl0c to inline here, and these two
// run on every storage key and value the node converts)
@trusted("passes the 32-byte cell d and the 32 bytes at p") fn w_load_be32(d: u64, p: u64) -> u64 {
    return w_load_be32_s(d, p);
}

@span(d, 32, p, 32) fn w_load_be32_s(d: u64, p: u64) -> u64 {
    let x0 = load64(p);
    let x1 = load64(p + 8);
    let x2 = load64(p + 16);
    let x3 = load64(p + 24);
    let l3 = bswap(x0);
    let l2 = bswap(x1);
    let l1 = bswap(x2);
    let l0 = bswap(x3);
    store64(d, l0);
    store64(d + 8, l1);
    store64(d + 16, l2);
    store64(d + 24, l3);
    return 0;
}

// a as 32 big-endian bytes at p.
@trusted("passes the 32 bytes at p and the 32-byte cell a") fn w_store_be32(p: u64, a: u64) -> u64 {
    return w_store_be32_s(p, a);
}

@span(p, 32, a, 32) fn w_store_be32_s(p: u64, a: u64) -> u64 {
    let l0 = load64(a);
    let l1 = load64(a + 8);
    let l2 = load64(a + 16);
    let l3 = load64(a + 24);
    let b3 = bswap(l3);
    let b2 = bswap(l2);
    let b1 = bswap(l1);
    let b0 = bswap(l0);
    store64(p, b3);
    store64(p + 8, b2);
    store64(p + 16, b1);
    store64(p + 24, b0);
    return 0;
}

// d = the n (<= 32) big-endian bytes buf[off..off+n].
@trusted("passes buf[off..off+n], n <= 32, and the 32-byte cell d") fn w_from_be(d: u64, buf: u64, off: u64, n: u64) -> u64 {
    return w_from_be_s(d, buf + off, n);
}

// d = the n big-endian bytes p[0..n].
@span(d, 32, p, n) @pre(n <= 32) fn w_from_be_s(d: u64, p: u64, n: u64) -> u64 {
    if n == 32 {
        return w_load_be32(d, p);
    }
    // an address (20 bytes: hd_ent, hd_warm, every storage access) and 16
    // bytes in three and two big-endian loads, within p[0..n]
    if n == 20 {
        let x0 = load64(p + 12);
        let x1 = load64(p + 4);
        let x2 = load64(p);
        let a0 = bswap(x0);
        let a1 = bswap(x1);
        let a2 = bswap(x2);
        store64(d, a0);
        store64(d + 8, a1);
        store64(d + 16, a2 >> 32);
        store64(d + 24, 0);
        return 0;
    }
    if n == 16 {
        return w_store4(d, w_bswap(load64(p + 8)), w_bswap(load64(p)), 0, 0);
    }
    // below 8 bytes: one limb, a byte at a time
    if n < 8 {
        let v = 0;
        let i = 0;
        while i < n fuel 8 {
            v = (v << 8) | load8(p + i);
            i = i + 1;
        }
        return w_store4(d, v, 0, 0, 0);
    }
    // else whole big-endian words from the end (each guard always holds:
    // it relates the load's end to n for the checks), and the n % 8 head
    // bytes from the top of the first word
    let l0 = 0;
    let l1 = 0;
    let l2 = 0;
    let l3 = 0;
    let o0 = n - 8;
    if o0 + 8 <= n {
        l0 = bswap(load64(p + o0));
    }
    if n >= 16 {
        let o1 = n - 16;
        if o1 + 8 <= n {
            l1 = bswap(load64(p + o1));
        }
    }
    if n >= 24 {
        let o2 = n - 24;
        if o2 + 8 <= n {
            l2 = bswap(load64(p + o2));
        }
    }
    let r = n % 8;
    if r != 0 {
        let h = bswap(load64(p)) >> (64 - 8 * r);
        let k = n / 8;
        if k == 1 {
            l1 = h;
        } else if k == 2 {
            l2 = h;
        } else {
            l3 = h;
        }
    }
    return w_store4(d, l0, l1, l2, l3);
}

// a as 32 big-endian bytes at buf[off..].
@total fn w_to_be(buf: u64, off: u64, a: u64) -> u64 {
    return w_store_be32(wadd(buf, off), a);
}

// Number of significant bytes of a.
@total @span(a, 32) fn w_bytelen(a: u64) -> u64 {
    return ((w_bitlen(a) & 511) + 7) / 8;
}

unitless w_from_be.off "a byte offset into buf; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
unitless w_to_be.off "a byte offset into buf; kept u64: seed/tlc inlines this small helper and binds a literal or const argument as an immediate only for a parameter spelled u64 (tl0c/gen.tl il_pu64), so a unit here changes the node ELF";
