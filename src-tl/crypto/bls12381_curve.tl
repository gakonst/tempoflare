// BLS12-381 groups in tl0 (once generated from a template, now maintained as
// source: G1 and G2 have the same shape over Fp and Fp2).
//   G1: y^2 = x^3 + 4 over Fp; G2: y^2 = x^3 + 4(u + 1) over Fp2 (M-twist).

@slots(fe, 12) const T_G1 = 288;
@slots(fe, 20) const T_G1M = 300;
@slots(fe, 20) const T_G2 = 320;
@slots(fe, 20) const T_G2M = 340;
@slots(fe, 2) const S_ZERO2 = 104;
@slots(fe, 2) const S_ONE2 = 106;

// ct-public: d a
@slots(fe, d, a)
fn ct_g1_mulb3(d: u64, a: u64) -> u64 {
    ct_fp_mul(d, a, S_B31M);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
fn ct_g2_mulb3(d: u64, a: u64) -> u64 {
    ct_fp2_mulfp(d, a, S_B31M);
    ct_fp2_mulxi(d, d);
    return 0;
}

@total
fn curve_init() -> u64 {
    bj_init();
    ct_fp_copy(S_ZERO2, S_ZERO);
    ct_fp_copy(S_ZERO2 + 1, S_ZERO);
    ct_fp_copy(S_ONE2, S_ONE);
    ct_fp_copy(S_ONE2 + 1, S_ZERO);
    return 0;
}

// Subgroup-check temps.
@slots(fe, 48) const T_SG = 6560;

// ---- g1: points over fp in homogeneous projective (X:Y:Z), at slot s:
// X = s, Y = s+1, Z = s+2*1; infinity is (0:1:0). Complete addition and
// doubling for a = 0 (Renes-Costello-Batina 2016, algorithms 7 and 9), so
// the ladder has no exceptional cases.

// ct-public: d s
@slots(fe, d, s)
@pre(d < BFP_NS3 && s < BFP_NS3)
fn ct_g1_copy(d: u64, s: u64) -> u64 {
    ct_fp_copy(d, s);
    ct_fp_copy(d + 1, s + 1);
    ct_fp_copy(d + 2 * 1, s + 2 * 1);
    return 0;
}

// ct-public: d
@slots(fe, d)
@pre(d < BFP_NS3)
fn ct_g1_set_inf(d: u64) -> u64 {
    ct_fp_copy(d, S_ZERO);
    ct_fp_copy(d + 1, S_ONE);
    ct_fp_copy(d + 2 * 1, S_ZERO);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS3 && a < BFP_NS2)
fn ct_g1_from_affine(d: u64, a: u64) -> u64 {
    ct_fp_copy(d, a);
    ct_fp_copy(d + 1, a + 1);
    ct_fp_copy(d + 2 * 1, S_ONE);
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
fn ct_g1_select(d: u64, bit: u64, a: u64, b: u64) -> u64 {
    ct_fp_select(d, bit, a, b);
    ct_fp_select(d + 1, bit, a + 1, b + 1);
    ct_fp_select(d + 2 * 1, bit, a + 2 * 1, b + 2 * 1);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS3 && a < BFP_NS3)
fn ct_g1_neg(d: u64, a: u64) -> u64 {
    ct_fp_copy(d, a);
    ct_fp_neg(d + 1, a + 1);
    ct_fp_copy(d + 2 * 1, a + 2 * 1);
    return 0;
}

// ct-public: d p q
@slots(fe, d, p, q)
@pre(d < BFP_NS3 && p < BFP_NS3 && q < BFP_NS3)
fn ct_g1_add_tl(d: u64, p: u64, q: u64) -> u64 {
    let x1 = p;
    let y1 = p + 1;
    let z1 = p + 2 * 1;
    let x2 = q;
    let y2 = q + 1;
    let z2 = q + 2 * 1;
    let t0 = T_G1;
    let t1 = T_G1 + 1;
    let t2 = T_G1 + 2 * 1;
    let t3 = T_G1 + 3 * 1;
    let t4 = T_G1 + 4 * 1;
    let x3 = T_G1 + 5 * 1;
    let y3 = T_G1 + 6 * 1;
    let z3 = T_G1 + 7 * 1;
    ct_fp_mul(t0, x1, x2);
    ct_fp_mul(t1, y1, y2);
    ct_fp_mul(t2, z1, z2);
    ct_fp_add(t3, x1, y1);
    ct_fp_add(t4, x2, y2);
    ct_fp_mul(t3, t3, t4);
    ct_fp_add(t4, t0, t1);
    ct_fp_sub(t3, t3, t4);
    ct_fp_add(t4, y1, z1);
    ct_fp_add(x3, y2, z2);
    ct_fp_mul(t4, t4, x3);
    ct_fp_add(x3, t1, t2);
    ct_fp_sub(t4, t4, x3);
    ct_fp_add(x3, x1, z1);
    ct_fp_add(y3, x2, z2);
    ct_fp_mul(x3, x3, y3);
    ct_fp_add(y3, t0, t2);
    ct_fp_sub(y3, x3, y3);
    ct_fp_add(x3, t0, t0);
    ct_fp_add(t0, x3, t0);
    ct_g1_mulb3(t2, t2);
    ct_fp_add(z3, t1, t2);
    ct_fp_sub(t1, t1, t2);
    ct_g1_mulb3(y3, y3);
    ct_fp_mul(x3, t4, y3);
    ct_fp_mul(t2, t3, t1);
    ct_fp_sub(x3, t2, x3);
    ct_fp_mul(y3, y3, t0);
    ct_fp_mul(t1, t1, z3);
    ct_fp_add(y3, t1, y3);
    ct_fp_mul(t0, t0, t3);
    ct_fp_mul(z3, z3, t4);
    ct_fp_add(z3, z3, t0);
    ct_g1_copy(d, x3);
    return 0;
}

// ct-public: d p
@slots(fe, d, p)
fn ct_g1_dbl_tl(d: u64, p: u64) -> u64 {
    let x = p;
    let y = p + 1;
    let z = p + 2 * 1;
    let t0 = T_G1;
    let t1 = T_G1 + 1;
    let t2 = T_G1 + 2 * 1;
    let x3 = T_G1 + 5 * 1;
    let y3 = T_G1 + 6 * 1;
    let z3 = T_G1 + 7 * 1;
    ct_fp_sqr(t0, y);
    ct_fp_add(z3, t0, t0);
    ct_fp_add(z3, z3, z3);
    ct_fp_add(z3, z3, z3);
    ct_fp_mul(t1, y, z);
    ct_fp_sqr(t2, z);
    ct_g1_mulb3(t2, t2);
    ct_fp_mul(x3, t2, z3);
    ct_fp_add(y3, t0, t2);
    ct_fp_mul(z3, t1, z3);
    ct_fp_add(t1, t2, t2);
    ct_fp_add(t2, t1, t2);
    ct_fp_sub(t0, t0, t2);
    ct_fp_mul(y3, t0, y3);
    ct_fp_add(y3, x3, y3);
    ct_fp_mul(t1, x, y);
    ct_fp_mul(x3, t0, t1);
    ct_fp_add(x3, x3, x3);
    ct_g1_copy(d, x3);
    return 0;
}

// d = k p for p in G1 (the order-r subgroup: the split below relies on
// sigma(p) = -x^2 p), k a raw scalar slot (low 256 bits, any value, also
// >= r), by the GLV split k = k0 + k1 x^2 (ct_sm_split1) and signed fixed
// windows of 5 bits over both halves at once (see the scalar
// multiplication section at the end). The same operations for every k and
// p; complete formulas, so no exceptional case (p, k p or a sum at
// infinity included). d may alias p.
// ct-public: d p k
@slots(fe, d, p, k)
@pre(d < BFP_NS3 && p < BFP_NS3 && k < NSLOT)
fn ct_g1_mul(d: u64, p: u64, k: u64) -> u64 {
    let t0 = SM_T;
    let t1 = SM_T + 48;
    let acc = SM_T + 96;
    let u = acc + 3;
    let b = acc + 6;
    ct_sm_split1(k);
    // t0 = p, 3p, ..., 31p; t1 = sigma(t0) = -x^2 t0
    ct_g1_copy(t0, p);
    ct_g1_dbl(u, p);
    let j = 1;
    while j < 16 fuel 15 {
        ct_g1_add(t0 + 3 * j, t0 + 3 * (j - 1), u);
        j = j + 1;
    }
    j = 0;
    while j < 16 fuel 16 {
        ct_fp_mul(t1 + 3 * j, t0 + 3 * j, S_BETA);
        ct_fp_copy(t1 + 3 * j + 1, t0 + 3 * j + 1);
        ct_fp_copy(t1 + 3 * j + 2, t0 + 3 * j + 2);
        j = j + 1;
    }
    // k1 x^2 p = -k1 sigma(p): k1's digits read t1 with the sign flipped.
    ct_sm_digit(b, SM_K, 5, 25, 1, 0);
    ct_g1_lookup(acc, t0, b);
    ct_sm_digit(b, SM_K + 4, 5, 25, 1, 1);
    ct_g1_lookup(u, t1, b);
    ct_g1_add(acc, acc, u);
    let i = 0;
    while i < 25 fuel 25 {
        j = 24 - i;
        ct_g1_dbl(acc, acc);
        ct_g1_dbl(acc, acc);
        ct_g1_dbl(acc, acc);
        ct_g1_dbl(acc, acc);
        ct_g1_dbl(acc, acc);
        ct_sm_digit(b, SM_K, 5, j, 0, 0);
        ct_g1_lookup(u, t0, b);
        ct_g1_add(acc, acc, u);
        ct_sm_digit(b, SM_K + 4, 5, j, 0, 1);
        ct_g1_lookup(u, t1, b);
        ct_g1_add(acc, acc, u);
        i = i + 1;
    }
    // The halves were made odd: take back p (k0 was even) and x^2 p =
    // -sigma(p) (k1 was even).
    ct_g1_neg(u, t0);
    ct_g1_add(u, acc, u);
    ct_g1_select(acc, sm_s[SM_E], u, acc);
    ct_g1_add(u, acc, t1);
    ct_g1_select(acc, sm_s[SM_E + 1], u, acc);
    ct_g1_copy(d, acc);
    return 0;
}

// Affine (x, y) of p into d, d+1; returns 1 if p is infinity (then d = 0).
// ct-public: d p
@slots(fe, d, p)
@pre(d < BFP_NS2 && p < BFP_NS3)
fn ct_g1_to_affine(d: u64, p: u64) -> u64 {
    let zi = T_G1M + 6 * 1;
    let inf = ct_fp_eq(p + 2 * 1, S_ZERO);
    ct_fp_inv(zi, p + 2 * 1);
    ct_fp_mul(d, p, zi);
    ct_fp_mul(d + 1, p + 1, zi);
    return inf;
}

@slots(fe, p)
@pre(p < BFP_NS3)
fn g1_is_inf(p: u64) -> u64 {
    return ct_fp_eq(p + 2 * 1, S_ZERO);
}

// 1 if affine (x, y) at a satisfies y^2 = x^3 + b.
@slots(fe, a)
@pre(a < BFP_NS2)
fn g1_on_curve(a: u64) -> u64 {
    let t = T_G1M + 7 * 1;
    let u = T_G1M + 8 * 1;
    ct_fp_sqr(t, a);
    ct_fp_mul(t, t, a);
    ct_fp_add(t, t, S_B1M);
    ct_fp_sqr(u, a + 1);
    return ct_fp_eq(t, u);
}

// 1 if the on-curve projective point p is in the order-r subgroup, by the
// endomorphism test (Bowe 2019, proven by Scott 2021, "A note on group
// membership tests for G1, G2 and GT": sigma(p) = -x^2 p, sigma(x, y) =
// (beta x, y)) instead of r * p = O. x^2 a runs as one Jacobian chain
// (g1_mul_x2_jac) on the affine a = (X Z, Y Z^2), the image of p = (X : Y : Z)
// on y^2 = x^3 + b Z^6 under (x, y) -> (Z^2 x, Z^3 y): the chain's formulas
// do not use b and sigma commutes with the map (beta in Fp), so the test
// holds there iff it holds for p; Z = 1 takes p's own (X, Y). One
// projective comparison at the end, no inversion. A chain that meets an
// exceptional addition (acc = +-a) or infinity has a of order below 2^128,
// not r: rejected. Public inputs (branches). Slots T_SG .. T_SG + 14.
@slots(fe, p)
@pre(p < BFP_NS3)
fn g1_in_subgroup(p: u64) -> u64 {
    if ct_fp_is_zero(p + 2) == 1 {
        return 1;
    }
    let a = p;
    let j = T_SG + 2;
    let t = T_SG + 6;
    if ct_fp_eq(p + 2, S_ONE) == 0 {
        a = T_SG;
        ct_fp_mul(a, p, p + 2);
        ct_fp_sqr(a + 1, p + 2);
        ct_fp_mul(a + 1, a + 1, p + 1);
    }
    if g1_mul_x2_jac(j, a, t) == 0 {
        return 0;
    }
    if ct_fp_is_zero(j + 2) == 1 {
        return 0;
    }
    // x^2 a == -sigma(a) = (beta x_a, -y_a): X == beta x_a Z^2, Y == -y_a Z^3
    ct_fp_sqr(t, j + 2);
    ct_fp_mul(t + 1, a, S_BETA);
    ct_fp_mul(t + 1, t + 1, t);
    if ct_fp_eq(j, t + 1) == 0 {
        return 0;
    }
    ct_fp_mul(t, t, j + 2);
    ct_fp_neg(t + 1, a + 1);
    ct_fp_mul(t + 1, t + 1, t);
    return ct_fp_eq(j + 1, t + 1);
}


// ---- g2: points over fp2 in homogeneous projective (X:Y:Z), at slot s:
// X = s, Y = s+2, Z = s+2*2; infinity is (0:1:0). Complete addition and
// doubling for a = 0 (Renes-Costello-Batina 2016, algorithms 7 and 9), so
// the ladder has no exceptional cases.

// ct-public: d s
@slots(fe, d, s)
@pre(d < BFP_NS6 && s < BFP_NS6)
fn ct_g2_copy(d: u64, s: u64) -> u64 {
    ct_fp2_copy(d, s);
    ct_fp2_copy(d + 2, s + 2);
    ct_fp2_copy(d + 2 * 2, s + 2 * 2);
    return 0;
}

// ct-public: d
@slots(fe, d)
@pre(d < BFP_NS6)
fn ct_g2_set_inf(d: u64) -> u64 {
    ct_fp2_copy(d, S_ZERO2);
    ct_fp2_copy(d + 2, S_ONE2);
    ct_fp2_copy(d + 2 * 2, S_ZERO2);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS6 && a < BFP_NS4)
fn ct_g2_from_affine(d: u64, a: u64) -> u64 {
    ct_fp2_copy(d, a);
    ct_fp2_copy(d + 2, a + 2);
    ct_fp2_copy(d + 2 * 2, S_ONE2);
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
fn ct_g2_select(d: u64, bit: u64, a: u64, b: u64) -> u64 {
    ct_fp2_select(d, bit, a, b);
    ct_fp2_select(d + 2, bit, a + 2, b + 2);
    ct_fp2_select(d + 2 * 2, bit, a + 2 * 2, b + 2 * 2);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < BFP_NS6 && a < BFP_NS6)
fn ct_g2_neg(d: u64, a: u64) -> u64 {
    ct_fp2_copy(d, a);
    ct_fp2_neg(d + 2, a + 2);
    ct_fp2_copy(d + 2 * 2, a + 2 * 2);
    return 0;
}

// ct-public: d p q
@slots(fe, d, p, q)
fn ct_g2_add_tl(d: u64, p: u64, q: u64) -> u64 {
    let x1 = p;
    let y1 = p + 2;
    let z1 = p + 2 * 2;
    let x2 = q;
    let y2 = q + 2;
    let z2 = q + 2 * 2;
    let t0 = T_G2;
    let t1 = T_G2 + 2;
    let t2 = T_G2 + 2 * 2;
    let t3 = T_G2 + 3 * 2;
    let t4 = T_G2 + 4 * 2;
    let x3 = T_G2 + 5 * 2;
    let y3 = T_G2 + 6 * 2;
    let z3 = T_G2 + 7 * 2;
    ct_fp2_mul(t0, x1, x2);
    ct_fp2_mul(t1, y1, y2);
    ct_fp2_mul(t2, z1, z2);
    ct_fp2_add(t3, x1, y1);
    ct_fp2_add(t4, x2, y2);
    ct_fp2_mul(t3, t3, t4);
    ct_fp2_add(t4, t0, t1);
    ct_fp2_sub(t3, t3, t4);
    ct_fp2_add(t4, y1, z1);
    ct_fp2_add(x3, y2, z2);
    ct_fp2_mul(t4, t4, x3);
    ct_fp2_add(x3, t1, t2);
    ct_fp2_sub(t4, t4, x3);
    ct_fp2_add(x3, x1, z1);
    ct_fp2_add(y3, x2, z2);
    ct_fp2_mul(x3, x3, y3);
    ct_fp2_add(y3, t0, t2);
    ct_fp2_sub(y3, x3, y3);
    ct_fp2_add(x3, t0, t0);
    ct_fp2_add(t0, x3, t0);
    ct_g2_mulb3(t2, t2);
    ct_fp2_add(z3, t1, t2);
    ct_fp2_sub(t1, t1, t2);
    ct_g2_mulb3(y3, y3);
    ct_fp2_mul(x3, t4, y3);
    ct_fp2_mul(t2, t3, t1);
    ct_fp2_sub(x3, t2, x3);
    ct_fp2_mul(y3, y3, t0);
    ct_fp2_mul(t1, t1, z3);
    ct_fp2_add(y3, t1, y3);
    ct_fp2_mul(t0, t0, t3);
    ct_fp2_mul(z3, z3, t4);
    ct_fp2_add(z3, z3, t0);
    ct_g2_copy(d, x3);
    return 0;
}

// ct-public: d p
@slots(fe, d, p)
fn ct_g2_dbl_tl(d: u64, p: u64) -> u64 {
    let x = p;
    let y = p + 2;
    let z = p + 2 * 2;
    let t0 = T_G2;
    let t1 = T_G2 + 2;
    let t2 = T_G2 + 2 * 2;
    let x3 = T_G2 + 5 * 2;
    let y3 = T_G2 + 6 * 2;
    let z3 = T_G2 + 7 * 2;
    ct_fp2_sqr(t0, y);
    ct_fp2_add(z3, t0, t0);
    ct_fp2_add(z3, z3, z3);
    ct_fp2_add(z3, z3, z3);
    ct_fp2_mul(t1, y, z);
    ct_fp2_sqr(t2, z);
    ct_g2_mulb3(t2, t2);
    ct_fp2_mul(x3, t2, z3);
    ct_fp2_add(y3, t0, t2);
    ct_fp2_mul(z3, t1, z3);
    ct_fp2_add(t1, t2, t2);
    ct_fp2_add(t2, t1, t2);
    ct_fp2_sub(t0, t0, t2);
    ct_fp2_mul(y3, t0, y3);
    ct_fp2_add(y3, x3, y3);
    ct_fp2_mul(t1, x, y);
    ct_fp2_mul(x3, t0, t1);
    ct_fp2_add(x3, x3, x3);
    ct_g2_copy(d, x3);
    return 0;
}

// d = k p for p in G2 (the order-r subgroup: the split below relies on
// psi(p) = x p), k a raw scalar slot (low 256 bits, any value, also >= r),
// by the 4-dimensional GLS split k = a0 + a1 |x| + a2 x^2 + a3 |x|^3
// (ct_sm_digits; |x|^i p = (-psi)^i p) and signed fixed windows of 4 bits
// over the four parts at once (see the scalar multiplication section at
// the end). The same operations for every k and p; complete formulas, so
// no exceptional case. d may alias p.
// ct-public: d p k
@slots(fe, d, p, k)
@pre(d < BFP_NS6 && p < BFP_NS6 && k < NSLOT)
fn ct_g2_mul(d: u64, p: u64, k: u64) -> u64 {
    let acc = SM_T + 192;
    let u = acc + 6;
    let b = acc + 12;
    ct_sm_split2(k);
    // table i = psi^i (p, 3p, ..., 15p)
    ct_g2_copy(SM_T, p);
    ct_g2_dbl(u, p);
    let j = 1;
    while j < 8 fuel 7 {
        ct_g2_add(SM_T + 6 * j, SM_T + 6 * (j - 1), u);
        j = j + 1;
    }
    j = 0;
    while j < 24 fuel 24 {
        ct_sm_psi(SM_T + 48 + 6 * j, SM_T + 6 * j);
        j = j + 1;
    }
    // a3 has 65 bits (17 windows), a0..a2 64 (16); part i reads table i
    // with the sign flipped for odd i.
    ct_sm_digit(b, SM_K + 12, 4, 16, 1, 1);
    ct_g2_lookup(acc, SM_T + 144, b);
    ct_g2_dbl(acc, acc);
    ct_g2_dbl(acc, acc);
    ct_g2_dbl(acc, acc);
    ct_g2_dbl(acc, acc);
    ct_sm_digit(b, SM_K + 12, 4, 15, 0, 1);
    ct_g2_lookup(u, SM_T + 144, b);
    ct_g2_add(acc, acc, u);
    let i = 0;
    while i < 3 fuel 3 {
        ct_sm_digit(b, SM_K + 4 * i, 4, 15, 1, i & 1);
        ct_g2_lookup(u, SM_T + 48 * i, b);
        ct_g2_add(acc, acc, u);
        i = i + 1;
    }
    let w = 0;
    while w < 15 fuel 15 {
        j = 14 - w;
        ct_g2_dbl(acc, acc);
        ct_g2_dbl(acc, acc);
        ct_g2_dbl(acc, acc);
        ct_g2_dbl(acc, acc);
        i = 0;
        while i < 4 fuel 4 {
            ct_sm_digit(b, SM_K + 4 * i, 4, j, 0, i & 1);
            ct_g2_lookup(u, SM_T + 48 * i, b);
            ct_g2_add(acc, acc, u);
            i = i + 1;
        }
        w = w + 1;
    }
    // The parts were made odd: take back |x|^i p = (-psi)^i p where a_i
    // was even.
    i = 0;
    while i < 4 fuel 4 {
        ct_sm_cneg2(u, SM_T + 48 * i, (i & 1) ^ 1);
        ct_g2_add(u, acc, u);
        ct_g2_select(acc, sm_s[SM_E + i], u, acc);
        i = i + 1;
    }
    ct_g2_copy(d, acc);
    return 0;
}

// Affine (x, y) of p into d, d+2; returns 1 if p is infinity (then d = 0).
// ct-public: d p
@slots(fe, d, p)
@pre(d < BFP_NS4 && p < BFP_NS6)
fn ct_g2_to_affine(d: u64, p: u64) -> u64 {
    let zi = T_G2M + 6 * 2;
    let inf = ct_fp2_eq(p + 2 * 2, S_ZERO2);
    ct_fp2_inv(zi, p + 2 * 2);
    ct_fp2_mul(d, p, zi);
    ct_fp2_mul(d + 2, p + 2, zi);
    return inf;
}

@slots(fe, p)
@pre(p < BFP_NS6)
fn g2_is_inf(p: u64) -> u64 {
    return ct_fp2_eq(p + 2 * 2, S_ZERO2);
}

// 1 if affine (x, y) at a satisfies y^2 = x^3 + b.
@slots(fe, a)
@pre(a < BFP_NS4)
fn g2_on_curve(a: u64) -> u64 {
    let t = T_G2M + 7 * 2;
    let u = T_G2M + 8 * 2;
    ct_fp2_sqr(t, a);
    ct_fp2_mul(t, t, a);
    ct_fp2_add(t, t, S_B2M);
    ct_fp2_sqr(u, a + 2);
    return ct_fp2_eq(t, u);
}

// 1 if the on-curve projective point p is in the order-r subgroup, by the
// endomorphism test (Scott 2021: psi(p) = x p = -|x| p) instead of r * p =
// O. |x| a runs as one Jacobian chain (g2_mul_absx_jac) on the affine a =
// (X Z, Y Z^2) on y^2 = x^3 + b Z^6, as in g1_in_subgroup; psi does not
// commute with that map (it conjugates Z), so the comparison takes |x| p =
// (X_j, Y_j, W = Z_j Z) in Jacobian coordinates against psi(p) = (c_x
// conj(X) / conj(Z), c_y conj(Y) / conj(Z)): X_j conj(Z) == c_x conj(X) W^2
// and -Y_j conj(Z) == c_y conj(Y) W^3. Z = 1 takes p's own (X, Y). An
// exceptional addition or infinity on the chain means an order below 2^64:
// rejected. Public inputs (branches). Slots T_SG .. T_SG + 28.
@slots(fe, p)
@pre(p < BFP_NS6)
fn g2_in_subgroup(p: u64) -> u64 {
    if ct_fp2_eq(p + 4, S_ZERO2) == 1 {
        return 1;
    }
    let a = p;
    let j = T_SG + 4;
    let t = T_SG + 11;
    let one = ct_fp2_eq(p + 4, S_ONE2);
    if one == 0 {
        a = T_SG;
        ct_fp2_mul(a, p, p + 4);
        ct_fp2_sqr(a + 2, p + 4);
        ct_fp2_mul(a + 2, a + 2, p + 2);
    }
    if g2_mul_absx_jac(j, a, t) == 0 {
        return 0;
    }
    if ct_fp2_eq(j + 4, S_ZERO2) == 1 {
        return 0;
    }
    let w = t;
    let w2 = t + 2;
    let zc = t + 4;
    let u = t + 6;
    let v = t + 8;
    ct_fp2_copy(w, j + 4);
    if one == 0 {
        ct_fp2_mul(w, w, p + 4);
        ct_fp2_conj(zc, p + 4);
    }
    ct_fp2_sqr(w2, w);
    ct_fp2_conj(u, p);
    ct_fp2_mul(u, u, S_PSIX);
    ct_fp2_mul(u, u, w2);
    ct_fp2_copy(v, j);
    if one == 0 {
        ct_fp2_mul(v, v, zc);
    }
    if ct_fp2_eq(u, v) == 0 {
        return 0;
    }
    ct_fp2_mul(w2, w2, w);
    ct_fp2_conj(u, p + 2);
    ct_fp2_mul(u, u, S_PSIY);
    ct_fp2_mul(u, u, w2);
    ct_fp2_neg(v, j + 2);
    if one == 0 {
        ct_fp2_mul(v, v, zc);
    }
    return ct_fp2_eq(u, v);
}


// x^2 = 0xac45a4010001a402_0000000100000000 (128 bits), for the G1 subgroup
// check by the endomorphism (sigma(a) = -x^2 a).
const G1_X2H = 0xac45a4010001a402;
const G1_X2L = 0x0000000100000000;

// g1_mul_x2_jac's tl0 body (bls12381_jit.tl dispatches): x^2 a in Jacobian
// coordinates by one double-and-add chain over x^2 adding a in mixed form.
// Doubling has no exceptional case (G1's curve has no point of order 2);
// an addition acc + a is exceptional only when acc = k a = +-a or infinity
// for some 1 < k < 2^128, which no point of order r allows; such an a gives
// 0. Temps t..t+6.
@slots(fe, d, a, t)
@pre(d < BFP_NS3 && a < BFP_NS3 && t < BFP_NS7)
fn g1_mul_x2_jac_tl(d: u64, a: u64, t: u64) -> u64 {
    let x = d;
    let y = d + 1;
    let z = d + 2;
    let t0 = t;
    let t1 = t + 1;
    let t2 = t + 2;
    let t3 = t + 3;
    let t4 = t + 4;
    let t5 = t + 5;
    let t6 = t + 6;
    let ok = 1;
    ct_fp_copy(x, a);
    ct_fp_copy(y, a + 1);
    ct_fp_copy(z, S_ONE);
    let i = 127;
    while i > 0 fuel 127 {
        i = i - 1;
        // dbl-2009-l: 2M + 5S
        ct_fp_mul(t5, y, z);
        ct_fp_add(z, t5, t5);
        ct_fp_sqr(t0, x);
        ct_fp_sqr(t1, y);
        ct_fp_sqr(t2, t1);
        ct_fp_add(t3, x, t1);
        ct_fp_sqr(t3, t3);
        ct_fp_sub(t3, t3, t0);
        ct_fp_sub(t3, t3, t2);
        ct_fp_add(t3, t3, t3);
        ct_fp_add(t4, t0, t0);
        ct_fp_add(t4, t4, t0);
        ct_fp_sqr(t5, t4);
        ct_fp_sub(x, t5, t3);
        ct_fp_sub(x, x, t3);
        ct_fp_sub(t3, t3, x);
        ct_fp_mul(y, t4, t3);
        ct_fp_add(t2, t2, t2);
        ct_fp_add(t2, t2, t2);
        ct_fp_add(t2, t2, t2);
        ct_fp_sub(y, y, t2);
        let bit = 0;
        if i >= 64 {
            bit = (G1_X2H >> (i - 64)) & 1;
        } else {
            bit = (G1_X2L >> i) & 1;
        }
        if bit == 1 {
            // madd-2007-bl: 7M + 4S
            ct_fp_sqr(t0, z);
            ct_fp_mul(t1, a, t0);
            ct_fp_mul(t2, a + 1, z);
            ct_fp_mul(t2, t2, t0);
            ct_fp_sub(t1, t1, x);
            if ct_fp_is_zero(t1) == 1 {
                ok = 0;
            }
            ct_fp_sqr(t3, t1);
            ct_fp_add(t4, t3, t3);
            ct_fp_add(t4, t4, t4);
            ct_fp_mul(t5, t1, t4);
            ct_fp_sub(t2, t2, y);
            ct_fp_add(t2, t2, t2);
            ct_fp_mul(t6, x, t4);
            ct_fp_add(z, z, t1);
            ct_fp_sqr(z, z);
            ct_fp_sub(z, z, t0);
            ct_fp_sub(z, z, t3);
            ct_fp_sqr(x, t2);
            ct_fp_sub(x, x, t5);
            ct_fp_sub(x, x, t6);
            ct_fp_sub(x, x, t6);
            ct_fp_sub(t6, t6, x);
            ct_fp_mul(t6, t2, t6);
            ct_fp_mul(t5, y, t5);
            ct_fp_add(t5, t5, t5);
            ct_fp_sub(y, t6, t5);
        }
    }
    return ok;
}

// g2_mul_absx_jac's tl0 body (bls12381_jit.tl dispatches): |x| a in
// Jacobian coordinates (X, Y, Z at d, d + 2, d + 4) for the affine Fp2 point
// a, by one double-and-add chain over |x| = 0xd201000000010000 adding a in
// mixed form, g1_mul_x2_jac_tl's formulas over Fp2 (they do not use the
// curve constant). Doubling has no exceptional case (the twist has no point
// of order 2); an addition acc + a is exceptional only when acc = k a =
// +-a or infinity for some 1 < k < 2^64, which no point of order r allows;
// such an a gives 0. Temps t..t+13.
@slots(fe, d, a, t)
@pre(d < BFP_NS6 && a < BFP_NS6 && t < BFP_NS14)
fn g2_mul_absx_jac_tl(d: u64, a: u64, t: u64) -> u64 {
    let x = d;
    let y = d + 2;
    let z = d + 4;
    let t0 = t;
    let t1 = t + 2;
    let t2 = t + 4;
    let t3 = t + 6;
    let t4 = t + 8;
    let t5 = t + 10;
    let t6 = t + 12;
    let ok = 1;
    ct_fp2_copy(x, a);
    ct_fp2_copy(y, a + 2);
    ct_fp2_copy(z, S_ONE2);
    let i = 63;
    while i > 0 fuel 63 {
        i = i - 1;
        // dbl-2009-l: 2M + 5S
        ct_fp2_mul(t5, y, z);
        ct_fp2_add(z, t5, t5);
        ct_fp2_sqr(t0, x);
        ct_fp2_sqr(t1, y);
        ct_fp2_sqr(t2, t1);
        ct_fp2_add(t3, x, t1);
        ct_fp2_sqr(t3, t3);
        ct_fp2_sub(t3, t3, t0);
        ct_fp2_sub(t3, t3, t2);
        ct_fp2_add(t3, t3, t3);
        ct_fp2_add(t4, t0, t0);
        ct_fp2_add(t4, t4, t0);
        ct_fp2_sqr(t5, t4);
        ct_fp2_sub(x, t5, t3);
        ct_fp2_sub(x, x, t3);
        ct_fp2_sub(t3, t3, x);
        ct_fp2_mul(y, t4, t3);
        ct_fp2_add(t2, t2, t2);
        ct_fp2_add(t2, t2, t2);
        ct_fp2_add(t2, t2, t2);
        ct_fp2_sub(y, y, t2);
        if ((BLS_ABSX >> i) & 1) == 1 {
            // madd-2007-bl: 7M + 4S
            ct_fp2_sqr(t0, z);
            ct_fp2_mul(t1, a, t0);
            ct_fp2_mul(t2, a + 2, z);
            ct_fp2_mul(t2, t2, t0);
            ct_fp2_sub(t1, t1, x);
            if ct_fp2_eq(t1, S_ZERO2) == 1 {
                ok = 0;
            }
            ct_fp2_sqr(t3, t1);
            ct_fp2_add(t4, t3, t3);
            ct_fp2_add(t4, t4, t4);
            ct_fp2_mul(t5, t1, t4);
            ct_fp2_sub(t2, t2, y);
            ct_fp2_add(t2, t2, t2);
            ct_fp2_mul(t6, x, t4);
            ct_fp2_add(z, z, t1);
            ct_fp2_sqr(z, z);
            ct_fp2_sub(z, z, t0);
            ct_fp2_sub(z, z, t3);
            ct_fp2_sqr(x, t2);
            ct_fp2_sub(x, x, t5);
            ct_fp2_sub(x, x, t6);
            ct_fp2_sub(x, x, t6);
            ct_fp2_sub(t6, t6, x);
            ct_fp2_mul(t6, t2, t6);
            ct_fp2_mul(t5, y, t5);
            ct_fp2_add(t5, t5, t5);
            ct_fp2_sub(y, t6, t5);
        }
    }
    return ok;
}

// ---- constant-time scalar multiplication (ct_g1_mul, ct_g2_mul) ----
// The scalar k (256 bits, public loops, no secret branch or address) is
// split with the endomorphisms: k = a0 + a1 c + a2 c^2 + a3 c^3 in base
// c = |x| (three long divisions by c, each word by a reciprocal and two
// masked corrections), a0..a2 < c < 2^64 and a3 < 2^256 / c^3 < 2^65. On
// G2 c p = -psi(p), so k p = sum a_i (-psi)^i p; on G1 c^2 p = -sigma(p),
// so k p = k0 p + k1 (-sigma(p)) with k0 = a0 + a1 c < 2^128 and k1 = a2 +
// a3 c < 2^129. Each part is made odd (a | 1, the dropped p added back
// under a mask at the end) and recoded in signed windows of w bits
// (Joye-Tunstall): window j of the odd a is v = bits jw .. jw + w of a,
// with bit 0 set, and digit v - 2^w (odd, |digit| < 2^w), the top window's
// digit v itself; so a = sum digit_j 2^(jw). A digit picks entry
// (|digit| - 1) / 2 of a table of the odd multiples, read whole by
// ct_g1_lookup / ct_g2_lookup (cmov in bls12381_jit.tl), negated when the
// digit is negative.
//
// Slots 14848..15103 (bls12381_fp.tl's map): SM_T.. the tables and temps
// (G1: 2 tables of 16 points, acc, u, the digit slot: 14848..14958; G2: 4
// tables of 8 points, acc, u, the digit slot: 14848..15052), SM_NEGT the
// tl0 lookup's temp.
@slots(fe, 205) const SM_T = 14848;
@slots(fe, 1) const SM_NEGT = 15100;
// floor((2^128 - 1) / c) - 2^64, c = BLS_ABSX (normalized: top bit set).
const SM_V = 4040297082790958773;
// sm_s: 0..3 the scalar, 4..7 a quotient, SM_K + 4 i part i (4 words, the
// top ones zero), SM_E + i 1 when part i was even.
const SM_K = 8;
const SM_E = 24;
var sm_s: [u64; 32];

// (u1 2^64 + u0) / c for u1 < c: the quotient into sm_s[q], returns the
// remainder (Moller-Granlund 2011, algorithm 4: q = u1 + 1 + the high word
// of v u1 + (u1, u0), then r = u0 - q c corrected once down and once up,
// both by masks).
// ct-public: q
fn ct_sm_div1(q: u64, u1: u64, u0: u64) -> u64 {
    let lo = wmul(SM_V, u1);
    let hi = mulhi(SM_V, u1);
    let q0 = adc(lo, u0, 0);
    let q1 = adc(hi, u1, carry());
    q1 = wadd(q1, 1);
    let r = wsub(u0, wmul(q1, BLS_ABSX));
    // r > q0: q1 - 1, r + c
    let x = sbb(q0, r, 0);
    let m = wsub(0, carry());
    q1 = wadd(q1, m);
    r = wadd(r, BLS_ABSX & m);
    // r >= c: q1 + 1, r - c
    x = sbb(r, BLS_ABSX, 0);
    m = wsub(carry(), 1);
    q1 = wsub(q1, m);
    r = wsub(r, BLS_ABSX & m);
    sm_s[q] = q1;
    return r;
}

// sm_s[q..q+3] = sm_s[s..s+3] / c; returns the remainder (q may be s).
// ct-public: q s
fn ct_sm_divc(q: u64, s: u64) -> u64 {
    let r = ct_sm_div1(q + 3, 0, sm_s[s + 3]);
    r = ct_sm_div1(q + 2, r, sm_s[s + 2]);
    r = ct_sm_div1(q + 1, r, sm_s[s + 1]);
    return ct_sm_div1(q, r, sm_s[s]);
}

// The base-c digits of the low 256 bits of raw slot k: sm_s[8] = a0,
// sm_s[9] = a1, sm_s[10] = a2, sm_s[4], sm_s[5] = a3 (low, high word).
// ct-public: k
// ct-reset: sm_s: every word of sm_s a scalar multiplication reads is written after this begins (0..10 here; the parts and their parity flags, SM_K .. SM_E + 3, by ct_sm_split1 and ct_sm_split2 before ct_sm_digit and the final selects read them; 28..31 are never read)
@slots(fe, k)
@pre(k < NSLOT)
fn ct_sm_digits(k: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        sm_s[i] = fe[k * NL + i];
        i = i + 1;
    }
    sm_s[8] = ct_sm_divc(4, 0);
    sm_s[9] = ct_sm_divc(4, 4);
    sm_s[10] = ct_sm_divc(4, 4);
    return 0;
}

// Part i at sm_s[SM_K + 4 i] made odd; sm_s[SM_E + i] = 1 if it was even.
// ct-public: i
fn ct_sm_odd(i: u64) -> u64 {
    let o = SM_K + 4 * i;
    sm_s[SM_E + i] = (sm_s[o] & 1) ^ 1;
    sm_s[o] = sm_s[o] | 1;
    return 0;
}

// G2's four parts a0..a3 (odd) at SM_K, SM_K + 4, SM_K + 8, SM_K + 12.
// ct-public: k
@slots(fe, k)
fn ct_sm_split2(k: u64) -> u64 {
    ct_sm_digits(k);
    let a0 = sm_s[8];
    let a1 = sm_s[9];
    let a2 = sm_s[10];
    let i = 0;
    while i < 16 fuel 16 {
        sm_s[SM_K + i] = 0;
        i = i + 1;
    }
    sm_s[SM_K] = a0;
    sm_s[SM_K + 4] = a1;
    sm_s[SM_K + 8] = a2;
    sm_s[SM_K + 12] = sm_s[4];
    sm_s[SM_K + 13] = sm_s[5];
    i = 0;
    while i < 4 fuel 4 {
        ct_sm_odd(i);
        i = i + 1;
    }
    return 0;
}

// G1's two parts (odd): k0 = a0 + a1 c at SM_K, k1 = a2 + a3 c at SM_K + 4.
// ct-public: k
@slots(fe, k)
fn ct_sm_split1(k: u64) -> u64 {
    ct_sm_digits(k);
    let a0 = sm_s[8];
    let a1 = sm_s[9];
    let a2 = sm_s[10];
    let a3l = sm_s[4];
    let a3h = sm_s[5];
    let i = 0;
    while i < 8 fuel 8 {
        sm_s[SM_K + i] = 0;
        i = i + 1;
    }
    let lo = wmul(a1, BLS_ABSX);
    let hi = mulhi(a1, BLS_ABSX);
    sm_s[SM_K] = adc(lo, a0, 0);
    sm_s[SM_K + 1] = adc(hi, 0, carry());
    // a3 c = a3l c + a3h c 2^64 (a3h is 0 or 1)
    lo = wmul(a3l, BLS_ABSX);
    hi = mulhi(a3l, BLS_ABSX);
    let ch = BLS_ABSX & wsub(0, a3h);
    sm_s[SM_K + 4] = adc(lo, a2, 0);
    sm_s[SM_K + 5] = adc(hi, ch, carry());
    sm_s[SM_K + 6] = carry();
    ct_sm_odd(0);
    ct_sm_odd(1);
    return 0;
}

// Window j (width w) of the odd part at sm_s[o..o+3] into slot b: limb 0
// the table entry (|digit| - 1) / 2, limb 1 the sign (1: negative) xor neg.
// top: j is the part's last window (digit v > 0, since the part is below
// 2^(w (j + 1))).
// ct-public: b o w j top neg
@slots(fe, b)
fn ct_sm_digit(b: u64, o: u64, w: u64, j: u64, top: u64, neg: u64) -> u64 {
    let pos = j * w;
    let l = o + pos / 64;
    let off = pos % 64;
    let v = (sm_s[l] >> off) | ((sm_s[l + 1] << 1) << (63 - off));
    v = (v & ((1 << (w + 1)) - 1)) | 1;
    let idx = v >> 1;
    let h = (1 << (w - 1)) - 1;
    // regular window: digit 2 idx + 1 - 2^w, negative when idx < 2^(w-1)
    let s = ((idx >> (w - 1)) ^ 1) & (top ^ 1);
    fe[b * NL] = (idx & h) ^ (h & wsub(0, s));
    fe[b * NL + 1] = s ^ neg;
    return 0;
}

// The tl0 body of ct_g1_lookup / ct_g2_lookup: d = (-1)^s entry e of the
// table at t of n points of m slots (e, s in limbs 0, 1 of slot b), every
// entry read under a mask; the Y slots (m / 3 of them from m / 3) negated
// when s is 1.
// ct-public: d t b n m
@slots(fe, d, t, b)
@pre(d < BFP_NS6 && t < BFP_NS96 && b < NSLOT && n <= 16 && m <= 6)
fn ct_sm_lookup_tl(d: u64, t: u64, b: u64, n: u64, m: u64) -> u64 {
    let e = fe[b * NL];
    let s = fe[b * NL + 1];
    let i = 0;
    while i < m fuel 6 {
        let r0 = 0;
        let r1 = 0;
        let r2 = 0;
        let r3 = 0;
        let r4 = 0;
        let r5 = 0;
        let j = 0;
        while j < n fuel 16 {
            let x = j ^ e;
            let mk = wsub(0, ((x | wsub(0, x)) >> 63) ^ 1);
            let o = (t + j * m + i) * NL;
            r0 = r0 | (fe[o + 0] & mk);
            r1 = r1 | (fe[o + 1] & mk);
            r2 = r2 | (fe[o + 2] & mk);
            r3 = r3 | (fe[o + 3] & mk);
            r4 = r4 | (fe[o + 4] & mk);
            r5 = r5 | (fe[o + 5] & mk);
            j = j + 1;
        }
        let od = (d + i) * NL;
        fe[od + 0] = r0;
        fe[od + 1] = r1;
        fe[od + 2] = r2;
        fe[od + 3] = r3;
        fe[od + 4] = r4;
        fe[od + 5] = r5;
        i = i + 1;
    }
    let ny = m / 3;
    i = 0;
    while i < ny fuel 2 {
        ct_fp_neg(SM_NEGT, d + ny + i);
        ct_fp_select(d + ny + i, s, SM_NEGT, d + ny + i);
        i = i + 1;
    }
    return 0;
}

// d = psi(a) on the twist in projective coordinates: (conj(X) / gamma_{1,2},
// conj(Y) / gamma_{1,3}, conj(Z)); d must not alias a.
// ct-public: d a
@slots(fe, d, a)
fn ct_sm_psi(d: u64, a: u64) -> u64 {
    ct_fp2_conj(d, a);
    ct_fp2_mul(d, d, S_PSIX);
    ct_fp2_conj(d + 2, a + 2);
    ct_fp2_mul(d + 2, d + 2, S_PSIY);
    ct_fp2_conj(d + 4, a + 4);
    return 0;
}

// d = a, or -a when neg is 1 (public).
// ct-public: d a neg
@slots(fe, d, a)
fn ct_sm_cneg2(d: u64, a: u64, neg: u64) -> u64 {
    ct_g2_neg(d, a);
    ct_g2_select(d, neg, d, a);
    return 0;
}
