// BLS12-381 point encoding (ZCash / IETF compressed form) in tl0. Points
// are public, so this file branches freely. A compressed G1 point is 48
// bytes, held as one raw 384-bit slot: x big-endian with flags in the top
// three bits (bit 383 compressed, 382 infinity, 381 y is the larger root).
// A compressed G2 point is 96 bytes: x.c1 with the flags, then x.c0.

@slots(fe, 24) const T_CODEC = 400;
const FLAG_C = 9223372036854775808;
const FLAG_I = 4611686018427387904;
const FLAG_S = 2305843009213693952;
const FLAGS = 16140901064495857664;

// Sign of an Fp slot (Montgomery): 1 if its value > (p - 1) / 2.
@slots(fe, a)
@pre(a < NSLOT)
fn fp_sign(a: u64) -> u64 {
    let t = T_CODEC + 15;
    ct_fp_from_mont(t, a);
    return fp_raw_gt(t, K_HALF);
}

@slots(fe, a)
@pre(a < BFP_NS2)
fn fp2_sign(a: u64) -> u64 {
    if ct_fp_is_zero(a + 1) == 1 {
        return fp_sign(a);
    }
    return fp_sign(a + 1);
}

// Compress affine G1 point a (inf = 1 for infinity) into raw slot d.
@slots(fe, d, a)
@pre(d < NSLOT && a < BFP_NS2)
fn g1_compress(d: u64, a: u64, inf: u64) -> u64 {
    if inf == 1 {
        fp_zero_raw(d);
        fe[d * NL + 5] = FLAG_C | FLAG_I;
        return 0;
    }
    ct_fp_from_mont(d, a);
    fe[d * NL + 5] = fe[d * NL + 5] | FLAG_C;
    if fp_sign(a + 1) == 1 {
        fe[d * NL + 5] = fe[d * NL + 5] | FLAG_S;
    }
    return 0;
}

@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS4)
fn g2_compress(d: u64, a: u64, inf: u64) -> u64 {
    if inf == 1 {
        fp_zero_raw(d);
        fp_zero_raw(d + 1);
        fe[d * NL + 5] = FLAG_C | FLAG_I;
        return 0;
    }
    ct_fp_from_mont(d, a + 1);
    ct_fp_from_mont(d + 1, a);
    fe[d * NL + 5] = fe[d * NL + 5] | FLAG_C;
    if fp2_sign(a + 2) == 1 {
        fe[d * NL + 5] = fe[d * NL + 5] | FLAG_S;
    }
    return 0;
}

// Raw slot s with flags cleared into t; returns the flags; checks t < p.
@slots(fe, t, s)
@pre(t < NSLOT && s < NSLOT)
fn codec_strip(t: u64, s: u64) -> u64 {
    ct_fp_copy(t, s);
    let f = fe[s * NL + 5] & FLAGS;
    fe[t * NL + 5] = fe[t * NL + 5] & (FLAGS ^ ALL1);
    return f;
}

@slots(fe, t)
@pre(t < NSLOT)
fn raw_is_zero(t: u64) -> u64 {
    let i = 0;
    while i < NL fuel 6 {
        if fe[t * NL + i] != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Decode raw slot s into affine G1 point d (Montgomery). Returns 1 for a
// point on the curve, 2 for infinity, 0 for an invalid encoding. Does not
// check the subgroup.
@slots(fe, d, s)
@pre(d < BFP_NS2 && s < NSLOT)
fn g1_decompress(d: u64, s: u64) -> u64 {
    let t = T_CODEC;
    let f = codec_strip(t, s);
    if (f & FLAG_C) == 0 {
        return 0;
    }
    if (f & FLAG_I) != 0 {
        if (f & FLAG_S) != 0 || raw_is_zero(t) == 0 {
            return 0;
        }
        ct_fp_copy(d, S_ZERO);
        ct_fp_copy(d + 1, S_ZERO);
        return 2;
    }
    if fp_raw_gt(K_P, t) == 0 {
        return 0;
    }
    ct_fp_to_mont(d, t);
    ct_fp_sqr(t + 1, d);
    ct_fp_mul(t + 1, t + 1, d);
    ct_fp_add(t + 1, t + 1, S_B1M);
    fp_pow_pub(t + 2, t + 1, K_SQ);
    ct_fp_sqr(t + 3, t + 2);
    if ct_fp_eq(t + 3, t + 1) == 0 {
        return 0;
    }
    let want = 0;
    if (f & FLAG_S) != 0 {
        want = 1;
    }
    if fp_sign(t + 2) != want {
        ct_fp_neg(t + 2, t + 2);
    }
    ct_fp_copy(d + 1, t + 2);
    return 1;
}

// d = a^e over Fp2 (public exponent e, raw slot).
@slots(fe, d, a, e)
@pre(d < BFP_NS2 && a < BFP_NS2 && e < NSLOT)
fn fp2_pow(d: u64, a: u64, e: u64) -> u64 {
    let r = T_CODEC + 10;
    ct_fp2_copy(r, S_ONE2);
    let i = 0;
    while i < NL fuel 6 {
        let w = fe[e * NL + 5 - i];
        let k = 0;
        while k < 64 fuel 64 {
            ct_fp2_sqr(r, r);
            if ((w >> (63 - k)) & 1) == 1 {
                ct_fp2_mul(r, r, a);
            }
            k = k + 1;
        }
        i = i + 1;
    }
    ct_fp2_copy(d, r);
    return 0;
}

// Square root in Fp2 by the norm (two public Fp powers instead of two Fp2
// powers): n = a0^2 + a1^2, g = sqrt(n), delta = (a0 + g) / 2,
// t = delta^((p-3)/4). If t^2 delta = 1, x = t delta + (a1 t / 2) u; else
// delta is a non-square, the other root (a0 - g) / 2 = -a1^2 / (4 delta) is
// the square and x = a1 t / 2 - (t delta) u. a1 = 0 falls back to
// fp2_sqrt_gen. Returns 1 and d = sqrt(a) if a is a square, else 0.
// Temps T_CODEC + 16 .. + 23.
@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn fp2_sqrt(d: u64, a: u64) -> u64 {
    if ct_fp_is_zero(a + 1) == 1 {
        return fp2_sqrt_gen(d, a);
    }
    let n = T_CODEC + 16;
    let g = T_CODEC + 17;
    let dl = T_CODEC + 18;
    let tt2 = T_CODEC + 19;
    let x = T_CODEC + 20;
    let hh = T_CODEC + 22;
    let c = T_CODEC + 23;
    ct_fp_sqr(n, a);
    ct_fp_sqr(g, a + 1);
    ct_fp_add(n, n, g);
    fp_pow_pub(g, n, K_SQ);
    ct_fp_sqr(c, g);
    if ct_fp_eq(c, n) == 0 {
        return 0;
    }
    ct_fp_add(dl, a, g);
    ct_fp_mul(dl, dl, S_HALFM);
    fp_pow_pub(tt2, dl, S_PM34);
    ct_fp_mul(dl, tt2, dl);
    ct_fp_mul(c, dl, tt2);
    ct_fp_mul(hh, a + 1, tt2);
    ct_fp_mul(hh, hh, S_HALFM);
    if ct_fp_eq(c, S_ONE) == 1 {
        ct_fp_copy(x, dl);
        ct_fp_copy(x + 1, hh);
    } else {
        ct_fp_copy(x, hh);
        ct_fp_neg(x + 1, dl);
    }
    ct_fp2_sqr(n, x);
    if ct_fp2_eq(n, a) == 0 {
        return 0;
    }
    ct_fp2_copy(d, x);
    return 1;
}

// Square root in Fp2 (p = 3 mod 4; Adj and Rodriguez-Henriquez, alg. 9).
// Returns 1 and d = sqrt(a) if a is a square, else 0.
@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn fp2_sqrt_gen(d: u64, a: u64) -> u64 {
    let a1 = T_CODEC + 4;
    let x0 = T_CODEC + 6;
    let al = T_CODEC + 8;
    fp2_pow(a1, a, K_P34);
    ct_fp2_mul(x0, a1, a);
    ct_fp2_mul(al, a1, x0);
    if ct_fp_eq(al, S_NEG1) == 1 && ct_fp_is_zero(al + 1) == 1 {
        // x = u * x0 = -x0.c1 + x0.c0 u
        ct_fp_neg(a1, x0 + 1);
        ct_fp_copy(a1 + 1, x0);
        ct_fp2_copy(d, a1);
    } else {
        ct_fp_add(al, al, S_ONE);
        fp2_pow(al, al, K_HALF);
        ct_fp2_mul(d, al, x0);
    }
    ct_fp2_sqr(a1, d);
    return ct_fp2_eq(a1, a);
}

// Decode raw slots s (x.c1 with flags), s+1 (x.c0) into affine G2 point d.
@slots(fe, d, s)
@pre(d < BFP_NS4 && s < BFP_NS2)
fn g2_decompress(d: u64, s: u64) -> u64 {
    let t = T_CODEC;
    let f = codec_strip(t + 1, s);
    ct_fp_copy(t, s + 1);
    if (f & FLAG_C) == 0 {
        return 0;
    }
    if (f & FLAG_I) != 0 {
        if (f & FLAG_S) != 0 || raw_is_zero(t) == 0 || raw_is_zero(t + 1) == 0 {
            return 0;
        }
        ct_fp2_copy(d, S_ZERO2);
        ct_fp2_copy(d + 2, S_ZERO2);
        return 2;
    }
    if fp_raw_gt(K_P, t) == 0 || fp_raw_gt(K_P, t + 1) == 0 {
        return 0;
    }
    ct_fp_to_mont(d, t);
    ct_fp_to_mont(d + 1, t + 1);
    ct_fp2_sqr(t + 2, d);
    ct_fp2_mul(t + 2, t + 2, d);
    ct_fp2_add(t + 2, t + 2, S_B2M);
    if fp2_sqrt(d + 2, t + 2) == 0 {
        return 0;
    }
    let want = 0;
    if (f & FLAG_S) != 0 {
        want = 1;
    }
    if fp2_sign(d + 2) != want {
        ct_fp2_neg(d + 2, d + 2);
    }
    return 1;
}
