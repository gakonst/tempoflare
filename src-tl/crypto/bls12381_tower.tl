// BLS12-381 extension tower in tl0, over bls12381_fp.tl:
//   Fp2  = Fp[u]/(u^2 + 1)          element at slot a: c0 = a, c1 = a+1
//   Fp6  = Fp2[v]/(v^3 - (u + 1))   element at a: Fp2 at a, a+2, a+4
//   Fp12 = Fp6[w]/(w^2 - v)         element at a: Fp6 at a, a+6
// Every value is a run of contiguous Fp slots, so an Fp12 is 12 slots and
// its coefficient of w^k (k = 2i + j for v^i w^j) is the Fp2 at a + 6j + 2i.
// Fp2 mul/sqr feed unreduced sums (< 2p) to ct_fp_mul, which accepts them.
// Each function owns a fixed temp range and calls only lower layers or
// functions with disjoint temps, so outputs may alias inputs.

@slots(fe, 4) const T2M = 128;
@slots(fe, 4) const T2S = 132;
@slots(fe, 4) const T2X = 136;
@slots(fe, 4) const T2I = 140;
@slots(fe, 20) const T6M = 144;
@slots(fe, 6) const T6V = 164;
@slots(fe, 22) const T6I = 170;
@slots(fe, 24) const T12M = 192;
@slots(fe, 24) const T12S = 216;
@slots(fe, 24) const T12I = 240;
@slots(fe, 2) const T12F = 264;
// An Fp12 at slot s takes s .. s + 11, below NSLOT.
const BFP_NS12 = NSLOT - 11;

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn ct_fp2_copy(d: u64, a: u64) -> u64 {
    ct_fp_copy(d, a);
    ct_fp_copy(d + 1, a + 1);
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn ct_fp2_add(d: u64, a: u64, b: u64) -> u64 {
    ct_fp_add(d, a, b);
    ct_fp_add(d + 1, a + 1, b + 1);
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn ct_fp2_sub(d: u64, a: u64, b: u64) -> u64 {
    ct_fp_sub(d, a, b);
    ct_fp_sub(d + 1, a + 1, b + 1);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn ct_fp2_neg(d: u64, a: u64) -> u64 {
    ct_fp_neg(d, a);
    ct_fp_neg(d + 1, a + 1);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn ct_fp2_conj(d: u64, a: u64) -> u64 {
    ct_fp_copy(d, a);
    ct_fp_neg(d + 1, a + 1);
    return 0;
}

// c0 = a0 b0 + a1 (-b1), c1 = a0 b1 + a1 b0, each one fused ct_fp_mul2.
// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn ct_fp2_mul_tl(d: u64, a: u64, b: u64) -> u64 {
    ct_fp_neg(T2M, b + 1);
    ct_fp_mul2(T2M + 1, a, b + 1, a + 1, b);
    ct_fp_mul2(d, a, b, a + 1, T2M);
    ct_fp_copy(d + 1, T2M + 1);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn ct_fp2_sqr_tl(d: u64, a: u64) -> u64 {
    ct_fp_addnr(T2S, a, a + 1);
    ct_fp_sub(T2S + 1, a, a + 1);
    ct_fp_mul(T2S + 2, a, a + 1);
    ct_fp_mul(d, T2S, T2S + 1);
    ct_fp_add(d + 1, T2S + 2, T2S + 2);
    return 0;
}

// d = a * s, s an Fp slot not aliasing d.
// ct-public: d a s
@slots(fe, d, a, s)
@pre(d < BFP_NS2 && a < BFP_NS2 && s < NSLOT)
fn ct_fp2_mulfp(d: u64, a: u64, s: u64) -> u64 {
    ct_fp_mul(d, a, s);
    ct_fp_mul(d + 1, a + 1, s);
    return 0;
}

// d = a * (u + 1).
// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn ct_fp2_mulxi(d: u64, a: u64) -> u64 {
    ct_fp_sub(T2X, a, a + 1);
    ct_fp_add(d + 1, a, a + 1);
    ct_fp_copy(d, T2X);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@total
@pre(d < BFP_NS2 && a < BFP_NS2)
fn ct_fp2_inv(d: u64, a: u64) -> u64 {
    ct_fp_sqr(T2I, a);
    ct_fp_sqr(T2I + 1, a + 1);
    ct_fp_add(T2I, T2I, T2I + 1);
    ct_fp_inv(T2I, T2I);
    ct_fp_mul(d, a, T2I);
    ct_fp_mul(T2I + 1, a + 1, T2I);
    ct_fp_neg(d + 1, T2I + 1);
    return 0;
}

// ct-public: a b
@slots(fe, a, b)
@pre(a < BFP_NS2 && b < BFP_NS2)
fn ct_fp2_eq(a: u64, b: u64) -> u64 {
    return ct_fp_eq(a, b) & ct_fp_eq(a + 1, b + 1);
}

// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn ct_fp2_select(d: u64, bit: u64, a: u64, b: u64) -> u64 {
    ct_fp_select(d, bit, a, b);
    ct_fp_select(d + 1, bit, a + 1, b + 1);
    return 0;
}

// ---- Fp6 ----

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS6 && a < BFP_NS6)
fn ct_fp6_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        ct_fp_copy(d + i, a + i);
        i = i + 1;
    }
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < BFP_NS6 && a < BFP_NS6 && b < BFP_NS6)
fn ct_fp6_add(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        ct_fp_add(d + i, a + i, b + i);
        i = i + 1;
    }
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < BFP_NS6 && a < BFP_NS6 && b < BFP_NS6)
fn ct_fp6_sub(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        ct_fp_sub(d + i, a + i, b + i);
        i = i + 1;
    }
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS6 && a < BFP_NS6)
fn ct_fp6_neg(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        ct_fp_neg(d + i, a + i);
        i = i + 1;
    }
    return 0;
}

// ---- bls5: lazy reduction. Products stay double width (bfw slots, see
// bls12381_fp.tl) through the Karatsuba combinations and each output Fp
// coefficient is reduced once (ct_fp_redcw). Interval bounds (units of p^2,
// inputs reduced): Fp6 coefficients in (-27, 30), Fp12 mul in (-84, 78),
// Fp12 sqr in (-85, 81), the sparse line product in (-40, 38), all inside
// ct_fp_redcw's (-1024, 5000). Wide W6 = 0..7 (ct_fp6_mulw), W6O = 8..13,
// W12 = 16..39; Fp temps T6W = 266..269, T12W = 270..281.
const W6 = 0;
const W6O = 8;
const W12 = 16;
@slots(fe, 4) const T6W = 266;
@slots(fe, 12) const T12W = 270;

// ct_fp6_mulw (w..w+5 wide = a b) is straight-line code in bls12381_fpmul.tl.

// d..d+5 = the 6 wide slots w..w+5 reduced.
// ct-public: d w
@slots(fe, d)
@pre(d < BFP_NS6 && w < BFW_NS6)
fn ct_fp_redcw6(d: u64, w: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        ct_fp_redcw(d + i, w + i);
        i = i + 1;
    }
    return 0;
}

// Wide Fp6 helpers over 6 slots.
// ct-public: w x y
@pre(w < BFW_NS6 && x < BFW_NS6 && y < BFW_NS6)
fn ct_fpw6_add(w: u64, x: u64, y: u64) -> u64 {
    ct_fpw2_add(w, x, y);
    ct_fpw2_add(w + 2, x + 2, y + 2);
    ct_fpw2_add(w + 4, x + 4, y + 4);
    return 0;
}

// ct-public: w x y
@pre(w < BFW_NS6 && x < BFW_NS6 && y < BFW_NS6)
fn ct_fpw6_sub(w: u64, x: u64, y: u64) -> u64 {
    ct_fpw2_sub(w, x, y);
    ct_fpw2_sub(w + 2, x + 2, y + 2);
    ct_fpw2_sub(w + 4, x + 4, y + 4);
    return 0;
}

// w = x + v y (wide Fp6; v y = (xi y2, y0, y1)); y is clobbered, w may
// alias x but not y.
// ct-public: w x y
@pre(w < BFW_NS6 && x < BFW_NS6 && y < BFW_NS6)
fn ct_fpw6_addv(w: u64, x: u64, y: u64) -> u64 {
    ct_fpw2_mulxi(y + 4, y + 4);
    ct_fpw2_add(w, x, y + 4);
    ct_fpw2_add(w + 2, x + 2, y);
    ct_fpw2_add(w + 4, x + 4, y + 2);
    return 0;
}


// Karatsuba with lazy reduction: six reductions.
// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < BFP_NS6 && a < BFP_NS6 && b < BFP_NS6)
fn ct_fp6_mul_tl(d: u64, a: u64, b: u64) -> u64 {
    ct_fp6_mulw(W6O, a, b);
    ct_fp_redcw6(d, W6O);
    return 0;
}

// d = a * v = (xi a2, a0, a1).
// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS6 && a < BFP_NS6)
fn ct_fp6_mulv(d: u64, a: u64) -> u64 {
    ct_fp2_mulxi(T6V, a + 4);
    ct_fp2_copy(T6V + 2, a);
    ct_fp2_copy(T6V + 4, a + 2);
    ct_fp6_copy(d, T6V);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS6 && a < BFP_NS6)
fn ct_fp6_inv(d: u64, a: u64) -> u64 {
    let c0 = T6I;
    let c1 = T6I + 2;
    let c2 = T6I + 4;
    let t = T6I + 6;
    let s = T6I + 8;
    // c0 = a0^2 - xi a1 a2
    ct_fp2_sqr(c0, a);
    ct_fp2_mul(t, a + 2, a + 4);
    ct_fp2_mulxi(t, t);
    ct_fp2_sub(c0, c0, t);
    // c1 = xi a2^2 - a0 a1
    ct_fp2_sqr(c1, a + 4);
    ct_fp2_mulxi(c1, c1);
    ct_fp2_mul(t, a, a + 2);
    ct_fp2_sub(c1, c1, t);
    // c2 = a1^2 - a0 a2
    ct_fp2_sqr(c2, a + 2);
    ct_fp2_mul(t, a, a + 4);
    ct_fp2_sub(c2, c2, t);
    // t = a0 c0 + xi (a2 c1 + a1 c2)
    ct_fp2_mul(t, a + 4, c1);
    ct_fp2_mul(s, a + 2, c2);
    ct_fp2_add(t, t, s);
    ct_fp2_mulxi(t, t);
    ct_fp2_mul(s, a, c0);
    ct_fp2_add(t, t, s);
    ct_fp2_inv(t, t);
    ct_fp2_mul(d, c0, t);
    ct_fp2_mul(d + 2, c1, t);
    ct_fp2_mul(d + 4, c2, t);
    return 0;
}

// ---- Fp12 ----

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS12 && a < BFP_NS12)
fn ct_fp12_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 12 fuel 12 {
        ct_fp_copy(d + i, a + i);
        i = i + 1;
    }
    return 0;
}

// ct-public: d
@slots(fe, d)
@pre(d < BFP_NS12)
fn ct_fp12_one(d: u64) -> u64 {
    let i = 0;
    while i < 12 fuel 12 {
        ct_fp_copy(d + i, S_ZERO);
        i = i + 1;
    }
    ct_fp_copy(d, S_ONE);
    return 0;
}

// Karatsuba over Fp6 with every product kept wide: 18 Fp2 products and
// 12 reductions.
// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < BFP_NS12 && a < BFP_NS12 && b < BFP_NS12)
fn ct_fp12_mul_tl(d: u64, a: u64, b: u64) -> u64 {
    let t0 = W12;
    let t1 = W12 + 6;
    let s = W12 + 12;
    ct_fp6_mulw(t0, a, b);
    ct_fp6_mulw(t1, a + 6, b + 6);
    ct_fp6_add(T12W, a, a + 6);
    ct_fp6_add(T12W + 6, b, b + 6);
    ct_fp6_mulw(s, T12W, T12W + 6);
    ct_fpw6_sub(s, s, t0);
    ct_fpw6_sub(s, s, t1);
    ct_fpw6_addv(t0, t0, t1);
    ct_fp_redcw6(d, t0);
    ct_fp_redcw6(d + 6, s);
    return 0;
}

// (A + Bw)^2 = (A+B)(A+vB) - t - vt + 2t w, t = AB, products kept wide.
// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS12 && a < BFP_NS12)
fn ct_fp12_sqr_tl(d: u64, a: u64) -> u64 {
    let t = W12;
    let s = W12 + 6;
    let u = W12 + 12;
    ct_fp6_mulw(t, a, a + 6);
    ct_fp6_add(T12W, a, a + 6);
    ct_fp6_mulv(T12W + 6, a + 6);
    ct_fp6_add(T12W + 6, T12W + 6, a);
    ct_fp6_mulw(s, T12W, T12W + 6);
    ct_fpw6_sub(s, s, t);
    ct_fpw6_add(u, t, t);
    ct_fpw2_mulxi(t + 4, t + 4);
    ct_fpw2_sub(s, s, t + 4);
    ct_fpw2_sub(s + 2, s + 2, t);
    ct_fpw2_sub(s + 4, s + 4, t + 2);
    ct_fp_redcw6(d, s);
    ct_fp_redcw6(d + 6, u);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS12 && a < BFP_NS12)
fn ct_fp12_conj(d: u64, a: u64) -> u64 {
    ct_fp6_copy(d, a);
    ct_fp6_neg(d + 6, a + 6);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS12 && a < BFP_NS12)
fn ct_fp12_inv(d: u64, a: u64) -> u64 {
    let t0 = T12I;
    let t1 = T12I + 6;
    ct_fp6_mul(t0, a, a);
    ct_fp6_mul(t1, a + 6, a + 6);
    ct_fp6_mulv(t1, t1);
    ct_fp6_sub(t0, t0, t1);
    ct_fp6_inv(t0, t0);
    ct_fp6_mul(d, a, t0);
    ct_fp6_mul(t1, a + 6, t0);
    ct_fp6_neg(d + 6, t1);
    return 0;
}

// ct-public: a b
@slots(fe, a, b)
@pre(a < BFP_NS12 && b < BFP_NS12)
fn ct_fp12_eq(a: u64, b: u64) -> u64 {
    let r = 1;
    let i = 0;
    while i < 12 fuel 12 {
        r = r & ct_fp_eq(a + i, b + i);
        i = i + 1;
    }
    return r;
}

// d = a^(p^n), n in 1..3: coefficient g of w^k becomes g' * gamma_{n,k},
// g' = conj(g) for odd n.
// ct-public: d a n
@slots(fe, d, a)
@pre(d < BFP_NS12 && a < BFP_NS12 && n >= 1 && n <= 3)
fn ct_fp12_frob(d: u64, a: u64, n: u64) -> u64 {
    let odd = n & 1;
    let j = 0;
    while j < 2 fuel 2 {
        let i = 0;
        while i < 3 fuel 3 {
            let s = a + 6 * j + 2 * i;
            let k = 2 * i + j;
            ct_fp2_conj(T12F, s);
            ct_fp2_select(T12F, odd, T12F, s);
            ct_fp2_mul(d + 6 * j + 2 * i, T12F, S_GAM + (n - 1) * 12 + 2 * k);
            i = i + 1;
        }
        j = j + 1;
    }
    return 0;
}
