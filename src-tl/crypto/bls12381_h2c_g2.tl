// BLS12-381 hash_to_G2 (RFC 9380, suite BLS12381G2_XMD:SHA-256_SSWU_RO_)
// and the G1/G2 helpers EIP-2537 needs, in tl0.
//
// Build after bls12381_h2c_g2_consts.tl and every other bls12381_*.tl file
// (it uses h2c's expand_message_xmd and field reduction); call h2g_init()
// after h2c_init(). Inputs are public (precompile arguments, messages), so
// this file branches; it calls the ct_ field and group code.
//
//   h2g_map(d, u)                  u Fp2 at u, u+1 (Montgomery) -> affine E2
//       point (SSWU on E2': y^2 = x^3 + 240i x + 1012(1+i), then the
//       3-isogeny; not cofactor-cleared) at d..d+3
//   h2g_map_proj(d, u)             the same point projective at d..d+5,
//       without the isogeny's inversion
//   h2g_clear(d, p)                d = h_eff p (projective, 6 slots) by
//       Budroni-Pintore with psi (RFC 9380 G.3), its two multiplications
//       by x on Jacobian chains (h2g_mul_x); d may alias p
//   hash_to_g2(d, msg, mlen, dst, dlen)   affine H(m) at d..d+3; returns 1
//       if the result is infinity (negligible probability)
//   g2_psi(d, p)                   the untwist-Frobenius-twist endomorphism
//   g1_in_g1(p) / g2_in_g2(p)      subgroup tests by endomorphism (Scott,
//       "A note on group membership tests for G1, G2 and GT", 2021):
//       phi(P) == -x^2 P on G1, psi(P) == x P on G2 (p projective, on the
//       curve): g1_in_subgroup / g2_in_subgroup
//   g2_mul_u64_pub(d, p, k)        d = k p for a public 64-bit k
//
// Slots: constants at H2G_K (47), temps H2G_T..H2G_T+59, points
// H2G_P..H2G_P+59 (all inside 3720..3899, owned by this file).

@slots(fe, 47) const H2G_K = 3720;
@slots(fe, 60) const H2G_T = 3770;
@slots(fe, 60) const H2G_P = 3840;
const H2G_ABSX = 0xd201000000010000;

var h2g_ready: u64;

fn h2g_init() -> u64 {
    let i = 0;
    while i < H2K_COUNT fuel 64 {
        let d = H2G_K + i;
        fp_zero_raw(d);
        let j = 0;
        while j < 96 fuel 96 {
            fp_push_hex(d, hexval(h2g_khex[i * 96 + j]));
            j = j + 1;
        }
        ct_fp_to_mont(d, d);
        i = i + 1;
    }
    ct_fp_sqr(H2G_C, H2G_K + H2K_Z);
    ct_fp_sqr(H2G_C + 1, H2G_K + H2K_Z + 1);
    ct_fp_add(H2G_C, H2G_C, H2G_C + 1);
    ct_fp_neg(H2G_C, H2G_C);
    ct_fp_sqrt_cand(H2G_C, H2G_C);
    h2g_ready = 1;
    return 0;
}

// sgn0 of an Fp2 slot pair (RFC 9380 4.1).
@slots(fe, a)
@pre(a < BFP_NS2)
fn fp2_sgn0(a: u64) -> u64 {
    let s0 = fp_sgn0(a);
    let z0 = ct_fp_is_zero(a);
    let s1 = fp_sgn0(a + 1);
    return s0 | (z0 & s1);
}

// sqrt(-N(Z)) in Fp (h2g_init; N(Z) = Z0^2 + Z1^2 is not a square in Fp,
// Z not being one in Fp2, so -N(Z) is) and the map's temps (H2G_MT, 32
// slots): bls12381_h2c.tl's range.
@slots(fe, 2) const H2G_C = 15150;
@slots(fe, 32) const H2G_MT = 15152;

// sqrt_ratio over Fp2 (RFC 9380 F.2.1 for SSWU): y = sqrt(U / V) and 1 when
// U / V is a square, else y = sqrt(Z U / V) and 0 (V != 0; public inputs).
// Two Fp exponentiations and no inversion: with A = U conj(V) and n = N(V),
// U / V = A / n, and the norm method of fp2_sqrt runs on A / n with its
// divisions folded into the exponentiations: G = sqrt(N(A)) (N(A / n) =
// N(A) / n^2; N(A) not a square means U / V is not, and then A becomes Z A
// and G = sqrt(-N(Z)) sqrt(-N(A))), e = (A0 + G) / 2 (or (A0 - G) / 2 when
// that is 0, which needs A1 = 0), so delta = e / n, and t = (e n^3)^((p-3)/4):
// t^2 = +-1 / (e n^3), so (e n t)^2 = +-delta and 1 / (e n t) = +-t n^2,
// giving y = (e n t) + (A1 t n / 2) i when e n is a square, else
// y = -(A1 t n / 2) + (e n t) i.
@slots(fe, y, u, v)
@pre(y < BFP_NS2 && u < BFP_NS2 && v < BFP_NS2)
fn h2g_sqrt_ratio(y: u64, u: u64, v: u64) -> u64 {
    let a = H2G_MT;
    let n = H2G_MT + 2;
    let g = H2G_MT + 3;
    let e = H2G_MT + 4;
    let t = H2G_MT + 5;
    let w = H2G_MT + 6;
    let s = H2G_MT + 7;
    ct_fp2_conj(a, v);
    ct_fp2_mul(a, u, a);
    ct_fp_sqr(n, v);
    ct_fp_sqr(w, v + 1);
    ct_fp_add(n, n, w);
    ct_fp_sqr(w, a);
    ct_fp_sqr(g, a + 1);
    ct_fp_add(w, w, g);
    fp_pow_pub(g, w, K_SQ);
    ct_fp_sqr(t, g);
    let sq = ct_fp_eq(t, w);
    if sq == 0 {
        ct_fp2_mul(a, a, H2G_K + H2K_Z);
        ct_fp_mul(g, g, H2G_C);
    }
    ct_fp_add(e, a, g);
    if ct_fp_is_zero(e) == 1 {
        ct_fp_sub(e, a, g);
    }
    ct_fp_mul(e, e, S_HALFM);
    ct_fp_sqr(w, n);
    ct_fp_mul(w, w, n);
    ct_fp_mul(w, w, e);
    fp_pow_pub(t, w, S_PM34);
    ct_fp_mul(s, e, n);
    ct_fp_mul(s, s, t);
    ct_fp_mul(w, a + 1, t);
    ct_fp_mul(w, w, n);
    ct_fp_mul(w, w, S_HALFM);
    // e n is a square iff (e n t)^2 n = e
    ct_fp_sqr(t, s);
    ct_fp_mul(t, t, n);
    if ct_fp_eq(t, e) == 1 {
        ct_fp_copy(y, s);
        ct_fp_copy(y + 1, w);
    } else {
        ct_fp_neg(y, w);
        ct_fp_copy(y + 1, s);
    }
    return sq;
}

// d = sum_i k_i xn^i xd^(3-i) over the 4 Fp2 coefficients at H2G_K + base
// (ascending), xd^2 and xd^3 given (d may not alias xn).
@slots(fe, d, xn, xd, xd2, xd3)
@pre(d < BFP_NS2 && base < H2K_COUNT && xn < BFP_NS2 && xd < BFP_NS2 && xd2 < BFP_NS2 && xd3 < BFP_NS2)
fn h2g_hpoly(d: u64, base: u64, xn: u64, xd: u64, xd2: u64, xd3: u64) -> u64 {
    let t = H2G_MT + 9;
    ct_fp2_copy(d, H2G_K + base + 6);
    ct_fp2_mul(d, d, xn);
    ct_fp2_mul(t, H2G_K + base + 4, xd);
    ct_fp2_add(d, d, t);
    ct_fp2_mul(d, d, xn);
    ct_fp2_mul(t, H2G_K + base + 2, xd2);
    ct_fp2_add(d, d, t);
    ct_fp2_mul(d, d, xn);
    ct_fp2_mul(t, H2G_K + base, xd3);
    ct_fp2_add(d, d, t);
    return 0;
}

// Simplified SWU onto E2' then the 3-isogeny to E2 into the projective
// point d (6 slots), with no inversion (as map_to_curve_g1_proj): x1 =
// xn / xd with xn = B (tv2 + 1), xd = A (tv2, or Z when tv2 = 0) for tv2 =
// Z^2 u^4 + Z u^2, g(x1) = U / V with V = xd^3, y from h2g_sqrt_ratio
// (x = Z u^2 x1 and y = Z u^3 sqrt(Z U / V) when g(x1) is not a square),
// and the isogeny evaluated on (xn, xd) homogeneously:
// (xn' / xd', y yn' / yd') = (xn' yd' : y yn' xd' : xd' yd').
@slots(fe, d, u)
@pre(d < BFP_NS6 && u < BFP_NS2)
fn h2g_map_proj(d: u64, u: u64) -> u64 {
    let tv1 = H2G_MT + 12;
    let tv2 = H2G_MT + 14;
    let xn = H2G_MT + 16;
    let xd = H2G_MT + 18;
    let xd2 = H2G_MT + 20;
    let gv = H2G_MT + 22;
    let gu = H2G_MT + 24;
    let y = H2G_MT + 26;
    let t = H2G_MT + 28;
    ct_fp2_sqr(tv1, u);
    ct_fp2_mul(tv1, tv1, H2G_K + H2K_Z);
    ct_fp2_sqr(tv2, tv1);
    ct_fp2_add(tv2, tv2, tv1);
    ct_fp2_add(xn, tv2, S_ONE2);
    ct_fp2_mul(xn, xn, H2G_K + H2K_B);
    if ct_fp2_eq(tv2, S_ZERO2) == 1 {
        ct_fp2_copy(xd, H2G_K + H2K_Z);
    } else {
        ct_fp2_neg(xd, tv2);
    }
    ct_fp2_mul(xd, xd, H2G_K + H2K_A);
    ct_fp2_sqr(xd2, xd);
    ct_fp2_mul(gv, xd2, xd);
    ct_fp2_sqr(gu, xn);
    ct_fp2_mul(t, xd2, H2G_K + H2K_A);
    ct_fp2_add(gu, gu, t);
    ct_fp2_mul(gu, gu, xn);
    ct_fp2_mul(t, gv, H2G_K + H2K_B);
    ct_fp2_add(gu, gu, t);
    if h2g_sqrt_ratio(y, gu, gv) == 0 {
        ct_fp2_mul(xn, xn, tv1);
        ct_fp2_mul(t, tv1, u);
        ct_fp2_mul(y, y, t);
    }
    if fp2_sgn0(u) != fp2_sgn0(y) {
        ct_fp2_neg(y, y);
    }
    let ixn = H2G_MT + 0;
    let ixd = H2G_MT + 2;
    let iyn = H2G_MT + 4;
    let iyd = H2G_MT + 6;
    h2g_hpoly(ixn, H2K_XN0, xn, xd, xd2, gv);
    h2g_hpoly(ixd, H2K_XD0, xn, xd, xd2, gv);
    h2g_hpoly(iyn, H2K_YN0, xn, xd, xd2, gv);
    h2g_hpoly(iyd, H2K_YD0, xn, xd, xd2, gv);
    ct_fp2_mul(d, ixn, iyd);
    ct_fp2_mul(t, y, iyn);
    ct_fp2_mul(d + 2, t, ixd);
    ct_fp2_mul(d + 4, ixd, iyd);
    return 0;
}

// The map as an affine point (bls12381_h2c.tl's slots H2G_Q.. hold the
// projective one).
@slots(fe, 6) const H2G_Q = 15144;

@slots(fe, d, u)
@pre(d < BFP_NS4 && u < BFP_NS2)
fn h2g_map(d: u64, u: u64) -> u64 {
    h2g_map_proj(H2G_Q, u);
    ct_g2_to_affine(d, H2G_Q);
    return 0;
}

// d = psi(p), projective: (c1 conj(X), c2 conj(Y), conj(Z)); d may alias p.
@slots(fe, d, p)
@pre(d < BFP_NS6 && p < BFP_NS6)
fn g2_psi(d: u64, p: u64) -> u64 {
    ct_fp2_conj(d, p);
    ct_fp2_mul(d, d, H2G_K + H2K_PSIX);
    ct_fp2_conj(d + 2, p + 2);
    ct_fp2_mul(d + 2, d + 2, H2G_K + H2K_PSIY);
    ct_fp2_conj(d + 4, p + 4);
    return 0;
}

// d = k p (projective, 6 slots) for a public 64-bit k; d may alias p.
@slots(fe, d, p)
@pre(d < BFP_NS6 && p < BFP_NS6)
fn g2_mul_u64_pub(d: u64, p: u64, k: u64) -> u64 {
    let acc = H2G_P + 48;
    let b = H2G_P + 54;
    ct_g2_copy(b, p);
    ct_g2_set_inf(acc);
    let i = 64;
    while i > 0 fuel 64 {
        i = i - 1;
        ct_g2_dbl(acc, acc);
        if ((k >> i) & 1) == 1 {
            ct_g2_add(acc, acc, b);
        }
    }
    ct_g2_copy(d, acc);
    return 0;
}

// d = x p with x = -0xd201000000010000 (the BLS parameter).
@slots(fe, d, p)
@pre(d < BFP_NS6 && p < BFP_NS6)
fn g2_mul_x(d: u64, p: u64) -> u64 {
    g2_mul_u64_pub(d, p, H2G_ABSX);
    ct_g2_neg(d, d);
    return 0;
}

// d = x p (projective, 6 slots; d may alias p) as g2_mul_x, by one
// Jacobian chain (bls12381_h2c.tl's h2c_mul_jac); g2_mul_x's complete-
// formula chain when p is infinity or the Jacobian chain meets an
// exceptional addition (p of small order).
@slots(fe, d, p)
@pre(d < BFP_NS6 && p < BFP_NS6)
fn h2g_mul_x(d: u64, p: u64) -> u64 {
    let b = H_JB;
    let s = H_JS;
    if ct_fp2_eq(p + 4, S_ZERO2) == 0 {
        // Jacobian (X Z, Y Z^2, Z)
        ct_fp2_mul(b, p, p + 4);
        ct_fp2_sqr(b + 2, p + 4);
        ct_fp2_mul(b + 2, b + 2, p + 2);
        ct_fp2_copy(b + 4, p + 4);
        if h2c_mul_jac(2, s, b) == 1 {
            // -(X, Y, Z) projective: (X Z, -Y, Z^3)
            ct_fp2_mul(d, s, s + 4);
            ct_fp2_neg(d + 2, s + 2);
            ct_fp2_sqr(d + 4, s + 4);
            ct_fp2_mul(d + 4, d + 4, s + 4);
            return 0;
        }
    }
    return g2_mul_x(d, p);
}

// h_eff p = [x^2 - x - 1] p + [x - 1] psi(p) + psi^2(2 p) (RFC 9380 G.3).
@slots(fe, d, p)
@pre(d < BFP_NS6 && p < BFP_NS6)
fn h2g_clear(d: u64, p: u64) -> u64 {
    let t1 = H2G_P;
    let t2 = H2G_P + 6;
    let t3 = H2G_P + 12;
    let pp = H2G_P + 18;
    ct_g2_copy(pp, p);
    h2g_mul_x(t1, pp);
    g2_psi(t2, pp);
    ct_g2_dbl(t3, pp);
    g2_psi(t3, t3);
    g2_psi(t3, t3);
    ct_g2_neg(t2, t2);
    ct_g2_add(t3, t3, t2);
    ct_g2_neg(t2, t2);
    ct_g2_add(t2, t1, t2);
    h2g_mul_x(t2, t2);
    ct_g2_add(t3, t3, t2);
    ct_g2_neg(t1, t1);
    ct_g2_add(t3, t3, t1);
    ct_g2_neg(pp, pp);
    ct_g2_add(d, t3, pp);
    return 0;
}

// 1 if the on-curve projective G1 point p is in G1: phi(p) == -x^2 p, by
// bls12381_curve.tl's g1_in_subgroup (one Jacobian chain over x^2).
@slots(fe, p)
@pre(p < BFP_NS3)
fn g1_in_g1(p: u64) -> u64 {
    return g1_in_subgroup(p);
}

// 1 if the on-curve projective G2 point p is in G2: psi(p) == x p, by
// bls12381_curve.tl's g2_in_subgroup (one Jacobian chain over |x|).
@slots(fe, p)
@pre(p < BFP_NS6)
fn g2_in_g2(p: u64) -> u64 {
    return g2_in_subgroup(p);
}

@span(msg, mlen, dst, dlen)
@slots(fe, d)
@pre(d < BFP_NS4 && dlen <= 255)
fn hash_to_g2(d: u64, msg: u64, mlen: u64, dst: u64, dlen: u64) -> u64 {
    let u = H2G_T + 40;
    let q = H2G_P + 36;
    h2c_expand_u(h2c_b, msg, mlen, dst, dlen, 256);
    h2c_field_u(u, h2c_b, 256);
    h2c_field_u(u + 2, h2c_b, 384);
    h2g_map_proj(q, u);
    h2g_map_proj(q + 6, u + 2);
    ct_g2_add(q, q, q + 6);
    h2g_clear(q, q);
    return ct_g2_to_affine(d, q);
}

