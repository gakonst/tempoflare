// BLS12-381 optimal ate pairing and MinSig verification in tl0.
//
// Miller loop over |x| = 0xd201000000010000 with T in Jacobian
// coordinates on the twist and Q affine; lines are evaluated at P as
// sparse Fp12 elements c0 + c1 v + c3 v w (scaled by Fp2 factors, which the
// final exponentiation kills). The loop does not conjugate for the negative
// x, matching py_ecc's pairing; blst/commonware's value is its conjugate
// (inverse), which gives the same answer in every product-of-pairings check.
// Lines multiply into f sparsely (bp_fp12_mul_line); the final
// exponentiation squares in the cyclotomic subgroup (Granger-Scott, all
// products wide: bls6) and raises to x with its 6-bit-weight addition
// chain, to the dense (|x| + 1) / 3 with a signed 4-bit window. The Miller
// doubling step keeps its squares and products wide (ct_fp2_sqrw).
// pairing() is exact: (p^6 - 1)(p^2 + 1), then the hard part (p^4 - p^2 + 1)/r =
// c (x + p)(x^2 + p^2 - 1) + 1 with c = (x - 1)^2 / 3; product checks
// (pairing_check_multi, minsig_verify) use the cheaper cube of it.
// Pairing inputs are public (verification), so this file may branch.

@slots(fe, 80) const T_ML = 640;
@slots(fe, 80) const T_FE = 720;
@slots(fe, 100) const T_VF = 800;
@slots(fe, 10) const PAIR_P = 900;
@slots(fe, 20) const PAIR_Q = 910;
@slots(fe, 30) const PAIR_T = 930;
@slots(fe, 4) const S_G2GEN = 108;

// ---- sparse line multiplication, cyclotomic squaring, final exponentiation

@slots(fe, 32) const T_SP = 6400;
@slots(fe, 40) const T_CY = 6440;
@slots(fe, 20) const T_XP = 6480;
@slots(fe, 20) const T_FX = 6500;
const BLS_ABSX = 15132376222941642752;
const BLS_Y3 = 5044125407647214251;

// ---- bls5: lazy sparse line product. Wide BW_LN = 40..79 (aa 40..45,
// bb 46..51, s 52..57, the mul01w temps 58..63); Fp temps BP_LS =
// T_SP + 32..39 and BP_LW = 6520..6527.
const BW_LN = 40;
@slots(fe, 8) const BP_LS = 6432;
@slots(fe, 8) const BP_LW = 6520;

// w..w+5 (wide) = a (c0 + c1 v), a reduced Fp6, c0 c1 reduced Fp2.
@slots(fe, a, c0, c1)
@pre(w < BFW_NS6 && a < BFP_NS6 && c0 < BFP_NS2 && c1 < BFP_NS2)
fn bp_fp6_mul01w(w: u64, a: u64, c0: u64, c1: u64) -> u64 {
    ct_bp_fp6_mul01w(w, a, c0, c1);
    return 0;
}

// w..w+5 (wide) = a (c1 v) = (xi a2 c1, a0 c1, a1 c1).
@slots(fe, a, c1)
@pre(w < BFW_NS6 && a < BFP_NS6 && c1 < BFP_NS2)
fn bp_fp6_mul1w(w: u64, a: u64, c1: u64) -> u64 {
    ct_fp2_mulw(w, a + 4, c1);
    ct_fpw2_mulxi(w, w);
    ct_fp2_mulw(w + 2, a, c1);
    ct_fp2_mulw(w + 4, a + 2, c1);
    return 0;
}

// f *= l for a Miller line l = c0 + c1 v + c3 v w (slots l, l + 2, l + 8):
// 13 Fp2 products kept wide, 12 reductions.
@slots(fe, f, l)
@pre(f < BFP_NS12 && l < BFP_NS12)
fn bp_fp12_mul_line_tl(f: u64, l: u64) -> u64 {
    let aa = BW_LN;
    let bb = BW_LN + 6;
    let s = BW_LN + 12;
    bp_fp6_mul01w(aa, f, l, l + 2);
    bp_fp6_mul1w(bb, f + 6, l + 8);
    ct_fp2_add(BP_LS, l + 8, l + 2);
    ct_fp6_add(BP_LS + 2, f + 6, f);
    bp_fp6_mul01w(s, BP_LS + 2, l, BP_LS);
    ct_fpw6_sub(s, s, aa);
    ct_fpw6_sub(s, s, bb);
    ct_fpw6_addv(aa, aa, bb);
    ct_fp_redcw6(f, aa);
    ct_fp_redcw6(f + 6, s);
    return 0;
}


// Wide slots of the Miller doubling step (ml_dbl_u).
const BW_CY = 80;

// d = a^2 for a in the cyclotomic subgroup (Granger-Scott): per Fp4 pair
// (za, zb) ct_bp_cyc_pair (bls12381_fpmul.tl) gives 3 (X - T - xi T) and 6 T
// (T = za zb, X = (za + zb)(za + xi zb)), each finished with -/+ 2z. Fp
// temps T_CY..T_CY+11. Output k reads only z_k = a + k after every pair is
// done, so d may alias a.
@slots(fe, d, a)
@pre(d < BFP_NS12 && a < BFP_NS12)
fn bp_cyc_sqr_tl(d: u64, a: u64) -> u64 {
    // z0 = a, z4 = a+2, z3 = a+4, z2 = a+6, z1 = a+8, z5 = a+10
    ct_bp_cyc_pair(T_CY, a, a + 8, 0);
    ct_bp_cyc_pair(T_CY + 4, a + 6, a + 4, 0);
    ct_bp_cyc_pair(T_CY + 8, a + 2, a + 10, 1);
    ct_bp_cyc_sub2z(d, T_CY, a);
    ct_bp_cyc_add2z(d + 8, T_CY + 2, a + 8);
    ct_bp_cyc_add2z(d + 6, T_CY + 10, a + 6);
    ct_bp_cyc_sub2z(d + 4, T_CY + 8, a + 4);
    ct_bp_cyc_sub2z(d + 2, T_CY + 4, a + 2);
    ct_bp_cyc_add2z(d + 10, T_CY + 6, a + 10);
    return 0;
}

// d = a^e for a cyclotomic a and a public e < 2^64 (e >= 1).
@slots(fe, d, a)
@pre(d < BFP_NS12 && a < BFP_NS12)
fn bp_cyc_pow(d: u64, a: u64, e: u64) -> u64 {
    let b = T_XP;
    ct_fp12_copy(b, a);
    ct_fp12_copy(d, a);
    let k = 63;
    while k > 0 && (e >> k) == 0 fuel 64 {
        k = k - 1;
    }
    while k > 0 fuel 64 {
        k = k - 1;
        bp_cyc_sqr(d, d);
        if ((e >> k) & 1) == 1 {
            ct_fp12_mul(d, d, b);
        }
    }
    return 0;
}

// bls6: d = a^e for a cyclotomic a and a public e < 2^63, by a signed
// 4-bit window (NAF-4 digits +-1, 3, 5, 7; the inverse is the conjugate).
// For the dense y = (|x| + 1) / 3: 62 squarings and 13 + 3 multiplications
// instead of 27. Table a^(2j+1) at T_ML + 12 j (j = 0..3), a^2 at
// T_ML + 48, the conjugate temp at T_ML + 60 (the Miller temps are free
// during the final exponentiation); d may alias a.
@range(31) var bp_ndig: [u64; 72];

@slots(fe, d, a)
@pre(d < BFP_NS12 && a < BFP_NS12)
fn bp_cyc_pow_naf(d: u64, a: u64, e: u64) -> u64 {
    let tab = T_ML;
    let a2 = T_ML + 48;
    let cj = T_ML + 60;
    ct_fp12_copy(tab, a);
    bp_cyc_sqr(a2, a);
    let j = 1;
    while j < 4 fuel 3 {
        ct_fp12_mul(tab + 12 * j, tab + 12 * (j - 1), a2);
        j = j + 1;
    }
    // digit k: 0, m (positive m), or 16 + m (negative m)
    let n = 0;
    let v = e;
    while v != 0 && n < 70 fuel 70 {
        let dg = 0;
        if (v & 1) == 1 {
            let m = v & 15;
            if m >= 8 {
                dg = 32 - m;
                // v < 2^63 + 16: the add does not wrap.
                v = wadd(v, 16 - m);
            } else {
                dg = m;
                // m = v & 15 <= v
                v = wsub(v, m);
            }
        }
        bp_ndig[n] = dg;
        v = v >> 1;
        n = n + 1;
    }
    let k = 0;
    if n > 0 {
        k = n - 1;
    }
    ct_fp12_copy(d, tab + 12 * (bp_ndig[k] / 2));
    while k > 0 fuel 70 {
        k = k - 1;
        bp_cyc_sqr(d, d);
        let dg = bp_ndig[k];
        if dg != 0 {
            if dg > 16 {
                ct_fp12_conj(cj, tab + 12 * ((dg - 16) / 2));
                ct_fp12_mul(d, d, cj);
            } else {
                ct_fp12_mul(d, d, tab + 12 * (dg / 2));
            }
        }
    }
    return 0;
}

// d = f^((p^6 - 1)(p^2 + 1)), into the cyclotomic subgroup.
@slots(fe, d, f)
@pre(d < BFP_NS12 && f < BFP_NS12)
fn bp_final_easy(d: u64, f: u64) -> u64 {
    let t = T_FX;
    ct_fp12_inv(t, f);
    ct_fp12_conj(d, f);
    ct_fp12_mul(d, d, t);
    ct_fp12_frob(t, d, 2);
    ct_fp12_mul(d, t, d);
    return 0;
}


// l += P-dependence: the unscaled line c0 + c1' v + c3' v w (ml_dbl_u,
// ml_add_u, a precomputed table) becomes c0 + (c1' xP) v + (c3' yP) v w.
@slots(fe, l, p)
@pre(l < BFP_NS12 && p < BFP_NS2)
fn ml_scale(l: u64, p: u64) -> u64 {
    ct_fp2_mulfp(l + 2, l + 2, p);
    ct_fp2_mulfp(l + 8, l + 8, p + 1);
    return 0;
}

// Doubling step on T (6 slots) with the tangent line at P into l.
@slots(fe, t, l, p)
@pre(t < BFP_NS6 && l < BFP_NS12 && p < BFP_NS2)
fn ml_dbl_tl(t: u64, l: u64, p: u64) -> u64 {
    ml_dbl_u(t, l);
    ml_scale(l, p);
    return 0;
}

// Doubling step on T with the unscaled tangent line (c1' = -E ZZ,
// c3' = Z3 ZZ) into l. bls6: squares and products kept wide (bfw
// BW_CY..BW_CY+11, free between the Miller loop's Fp12 square and line
// product), each output coefficient reduced once. Bounds (units of p^2,
// inputs reduced): sqrw re [0, 6), im [0, 2) ((X+B)^2: [0, 20), [0, 8));
// D 2((X+B)^2 - A - C) in (-24, 40); E = 3A [0, 18); X3 = F - 2D in
// (-80, 54); c0 = E X - 2B in (-13, 2); Y3 = E (D - X3) - 8C in (-49, 2).
@slots(fe, t, l)
@pre(t < BFP_NS6 && l < BFP_NS12)
fn ml_dbl_u(t: u64, l: u64) -> u64 {
    let x = t;
    let y = t + 2;
    let z = t + 4;
    let b = T_ML + 2;
    let d = T_ML + 6;
    let e = T_ML + 8;
    let zz = T_ML + 12;
    let s = T_ML + 14;
    let z3 = T_ML + 16;
    let wa = BW_CY;
    let wb = BW_CY + 2;
    let wc = BW_CY + 4;
    let wd = BW_CY + 6;
    let we = BW_CY + 8;
    let wt = BW_CY + 10;
    ct_fp2_sqrw(wa, x);
    ct_fp2_sqrw(wb, y);
    ct_fp_redcw(b, wb);
    ct_fp_redcw(b + 1, wb + 1);
    ct_fp2_sqrw(wc, b);
    // D = 2((X + B)^2 - A - C)
    ct_fp2_add(s, x, b);
    ct_fp2_sqrw(wd, s);
    ct_fpw2_sub(wd, wd, wa);
    ct_fpw2_sub(wd, wd, wc);
    ct_fpw2_add(wd, wd, wd);
    ct_fp_redcw(d, wd);
    ct_fp_redcw(d + 1, wd + 1);
    // E = 3A
    ct_fpw2_add(we, wa, wa);
    ct_fpw2_add(we, we, wa);
    ct_fp_redcw(e, we);
    ct_fp_redcw(e + 1, we + 1);
    // ZZ = Z^2, Z3 = 2 Y Z
    ct_fp2_sqrw(wt, z);
    ct_fp_redcw(zz, wt);
    ct_fp_redcw(zz + 1, wt + 1);
    ct_fp2_mulw(wt, y, z);
    ct_fpw2_add(wt, wt, wt);
    ct_fp_redcw(z3, wt);
    ct_fp_redcw(z3 + 1, wt + 1);
    // line: c0 = E X - 2B, c1 = -(E ZZ), c3 = Z3 ZZ
    ct_fp2_mulw(wt, e, x);
    ct_fpw2_sub(wt, wt, wb);
    ct_fpw2_sub(wt, wt, wb);
    ct_fp_redcw(l, wt);
    ct_fp_redcw(l + 1, wt + 1);
    ct_fp2_mulw(wt, e, zz);
    ct_fp_redcw(s, wt);
    ct_fp_redcw(s + 1, wt + 1);
    ct_fp2_neg(l + 2, s);
    ct_fp2_mulw(wt, z3, zz);
    ct_fp_redcw(l + 8, wt);
    ct_fp_redcw(l + 9, wt + 1);
    // X3 = F - 2D, F = E^2
    ct_fp2_sqrw(wa, e);
    ct_fpw2_sub(wa, wa, wd);
    ct_fpw2_sub(wa, wa, wd);
    ct_fp_redcw(x, wa);
    ct_fp_redcw(x + 1, wa + 1);
    // Y3 = E (D - X3) - 8C, Z3 = 2YZ
    ct_fp2_sub(s, d, x);
    ct_fp2_mulw(wt, e, s);
    ct_fpw2_add(wc, wc, wc);
    ct_fpw2_add(wc, wc, wc);
    ct_fpw2_add(wc, wc, wc);
    ct_fpw2_sub(wt, wt, wc);
    ct_fp_redcw(y, wt);
    ct_fp_redcw(y + 1, wt + 1);
    ct_fp2_copy(z, z3);
    return 0;
}

// Mixed addition T += Q (Q affine, 4 slots) with the line through T, Q at P.
@slots(fe, t, l, q, p)
@pre(t < BFP_NS6 && l < BFP_NS12 && q < BFP_NS4 && p < BFP_NS2)
fn ml_add_tl(t: u64, l: u64, q: u64, p: u64) -> u64 {
    ml_add_u(t, l, q);
    ml_scale(l, p);
    return 0;
}

// Mixed addition with the unscaled line (c1' = -R, c3' = Z3) into l.
@slots(fe, t, l, q)
@pre(t < BFP_NS6 && l < BFP_NS12 && q < BFP_NS4)
fn ml_add_u(t: u64, l: u64, q: u64) -> u64 {
    let x = t;
    let y = t + 2;
    let z = t + 4;
    let zz = T_ML;
    let u2 = T_ML + 2;
    let s2 = T_ML + 4;
    let h = T_ML + 6;
    let r = T_ML + 8;
    let hh = T_ML + 10;
    let hhh = T_ML + 12;
    let v = T_ML + 14;
    let s = T_ML + 16;
    ct_fp2_sqr(zz, z);
    ct_fp2_mul(u2, q, zz);
    ct_fp2_mul(s2, q + 2, z);
    ct_fp2_mul(s2, s2, zz);
    ct_fp2_sub(h, u2, x);
    ct_fp2_sub(r, s2, y);
    ct_fp2_sqr(hh, h);
    ct_fp2_mul(hhh, h, hh);
    ct_fp2_mul(v, x, hh);
    // Z3 = Z H; Y*HHH before Y changes
    let yh = T_ML + 18;
    ct_fp2_mul(yh, y, hhh);
    // X3 = R^2 - HHH - 2V
    ct_fp2_sqr(x, r);
    ct_fp2_sub(x, x, hhh);
    ct_fp2_sub(x, x, v);
    ct_fp2_sub(x, x, v);
    // Y3 = R (V - X3) - Y HHH
    ct_fp2_sub(s, v, x);
    ct_fp2_mul(s, r, s);
    ct_fp2_sub(y, s, yh);
    // Z3 = Z H
    ct_fp2_mul(z, z, h);
    // line: c0 = R xQ - yQ Z3, c1 = -R xP, c3 = Z3 yP
    ct_fp2_mul(s, r, q);
    ct_fp2_mul(v, q + 2, z);
    ct_fp2_sub(l, s, v);
    ct_fp2_neg(l + 2, r);
    ct_fp2_copy(l + 8, z);
    return 0;
}

// ---- bls4: precomputed Miller lines. A line table holds the BL_NLINE
// lines of f_{|x|,Q} in loop order (63 doublings and the 5 additions),
// BL_LSZ slots each: c0, c1', c3' (Fp2), the line at P being
// c0 + (c1' xP) v + (c3' yP) v w. BL_GEN (8192..8599) is the G2 generator's
// table, built on first use; BL_CACHE (8704..12799) holds BL_NCACHE
// per-public-key entries of BL_CSZ slots: the raw compressed key (2 slots),
// its affine point (+2..+5), its line table (+8). BL_T (6648..6653) is
// bl_precompute's T.
const BL_NLINE = 68;
const BL_LSZ = 6;
@slots(fe, 408) const BL_GEN = 8192;
@slots(fe, 4096) const BL_CACHE = 8704;
const BL_CSZ = 512;
const BL_NCACHE = 8;
@slots(fe, 6) const BL_T = 6648;
// Highest table slot bl_precompute takes: its BL_NLINE lines end at NSLOT.
const BL_NSTAB = NSLOT - BL_NLINE * BL_LSZ;
var bl_lb: [u64; 4];
var bl_cvalid: [u64; 8];
@range(BL_NCACHE - 1) var bl_cnext: u64;
var bl_genready: u64;
// Every entry bls_pk_lines builds is also saved outside the slot pool (its
// BL_CUSED slots: key, point, 68 lines) in one of BL_NSAVE round-robin
// saved entries, and a key found there is copied back into a slot entry
// instead of being decompressed, checked and precomputed again: a validator
// set larger than BL_NCACHE (mainnet's 18 share keys and the identity)
// verifies votes with every key in turn.
const BL_CUSED = 416;
const BL_NSAVE = 64;
// Limbs of one saved entry and of its raw key.
const BL_SAVEW = BL_CUSED * NL;
const BL_KEYW = 2 * NL;
var bl_save: [u64; 159744];
var bl_svalid: [u64; 64];
@range(BL_NSAVE - 1) var bl_snext: u64;

// Line table of the affine G2 point q (not infinity) into tab.
@slots(fe, tab, q)
@pre(tab <= BL_NSTAB && q < BFP_NS4)
fn bl_precompute(tab: u64, q: u64) -> u64 {
    let l = T_ML + 24;
    ct_fp2_copy(BL_T, q);
    ct_fp2_copy(BL_T + 2, q + 2);
    ct_fp2_copy(BL_T + 4, S_ONE2);
    let li = 0;
    let k = 63;
    while k > 0 fuel 63 {
        k = k - 1;
        ml_dbl_u(BL_T, l);
        // li < BL_NLINE at every store (63 doublings, 5 additions)
        if li < BL_NLINE {
            bl_store(tab + BL_LSZ * li, l);
            li = li + 1;
        }
        if ((BLS_ABSX >> k) & 1) == 1 {
            ml_add_u(BL_T, l, q);
            if li < BL_NLINE {
                bl_store(tab + BL_LSZ * li, l);
                li = li + 1;
            }
        }
    }
    return 0;
}

@slots(fe, d, l)
@pre(d < BFP_NS6 && l < BFP_NS12)
fn bl_store(d: u64, l: u64) -> u64 {
    ct_fp2_copy(d, l);
    ct_fp2_copy(d + 2, l + 2);
    ct_fp2_copy(d + 4, l + 8);
    return 0;
}

// Line li of table tab evaluated at affine P into l.
@slots(fe, l, lsrc, p)
@pre(l < BFP_NS12 && lsrc < BFP_NS6 && p < BFP_NS2)
fn bl_line(l: u64, lsrc: u64, p: u64) -> u64 {
    ct_fp2_copy(l, lsrc);
    ct_fp2_mulfp(l + 2, lsrc + 2, p);
    ct_fp2_mulfp(l + 8, lsrc + 4, p + 1);
    return 0;
}

// Make the G2 generator's table if it is not built yet.
fn bl_gen_lines() -> u64 {
    if bl_genready == 0 {
        bl_precompute(BL_GEN, S_G2GEN);
        bl_genready = 1;
    }
    return BL_GEN;
}

// Per-public-key line cache: the line table of the compressed G2 key at raw
// slots pk, pk + 1 (decompressed and subgroup-checked on a miss, then kept
// in one of BL_NCACHE round-robin entries), or 0 if pk is not a valid
// non-infinity key. The table slot can be passed to minsig_verify_lines.
@slots(fe, pkey)
@pre(pkey < BFP_NS2)
fn bls_pk_lines(pkey: u64) -> u64 {
    let i = 0;
    while i < BL_NCACHE fuel 8 {
        let c = BL_CACHE + BL_CSZ * i;
        if bl_cvalid[i] == 1 {
            if ct_fp_eq(c, pkey) == 1 && ct_fp_eq(c + 1, pkey + 1) == 1 {
                return c + 8;
            }
        }
        i = i + 1;
    }
    let s = 0;
    while s < BL_NSAVE fuel 64 {
        if bl_svalid[s] == 1 && bl_save_is(s, pkey) == 1 {
            let e = bl_cnext;
            let c = BL_CACHE + BL_CSZ * e;
            bl_cvalid[e] = 0;
            let j = 0;
            while j < BL_SAVEW fuel 2496 {
                fe[c * NL + j] = bl_save[s * BL_CUSED * NL + j];
                j = j + 1;
            }
            bl_cvalid[e] = 1;
            bl_cnext = (e + 1) % BL_NCACHE;
            return c + 8;
        }
        s = s + 1;
    }
    let q = T_VF + 16;
    let w = T_VF + 24;
    if g2_decompress(q, pkey) != 1 {
        return 0;
    }
    ct_g2_from_affine(w, q);
    if g2_in_subgroup(w) == 0 {
        return 0;
    }
    let e = bl_cnext;
    let c = BL_CACHE + BL_CSZ * e;
    bl_cvalid[e] = 0;
    ct_fp_copy(c, pkey);
    ct_fp_copy(c + 1, pkey + 1);
    ct_fp2_copy(c + 2, q);
    ct_fp2_copy(c + 4, q + 2);
    bl_precompute(c + 8, q);
    bl_cvalid[e] = 1;
    bl_cnext = (e + 1) % BL_NCACHE;
    let v = bl_snext;
    bl_svalid[v] = 0;
    let j = 0;
    while j < BL_SAVEW fuel 2496 {
        bl_save[v * BL_CUSED * NL + j] = fe[c * NL + j];
        j = j + 1;
    }
    bl_svalid[v] = 1;
    bl_snext = (v + 1) % BL_NSAVE;
    return c + 8;
}

// 1 when saved entry s holds the raw key pk, pk + 1.
@slots(fe, pkey)
@pre(s < BL_NSAVE && pkey < BFP_NS2)
fn bl_save_is(s: u64, pkey: u64) -> u64 {
    let j = 0;
    while j < BL_KEYW fuel 12 {
        if bl_save[s * BL_CUSED * NL + j] != fe[pkey * NL + j] {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// f = prod_i f_{|x|, Q_i}(P_i) for the n pairs at PAIR_P + 2i (affine G1)
// and PAIR_Q + 4i (affine G2); a pair with bl_lb[i] != 0 reads its lines
// from that table instead (PAIR_Q unused). Clears bl_lb.
@trusted("a pair's line table tb comes from bl_lb (BL_GEN or a BL_CACHE entry), set at run time")
@slots(fe, f)
fn miller_multi(f: u64, n: u64) -> u64 {
    let l = T_ML + 24;
    let i = 0;
    while i < n fuel 4 {
        ct_fp2_copy(PAIR_T + 6 * i, PAIR_Q + 4 * i);
        ct_fp2_copy(PAIR_T + 6 * i + 2, PAIR_Q + 4 * i + 2);
        ct_fp2_copy(PAIR_T + 6 * i + 4, S_ONE2);
        i = i + 1;
    }
    ct_fp12_one(f);
    let li = 0;
    let k = 63;
    while k > 0 fuel 63 {
        k = k - 1;
        let bit = (BLS_ABSX >> k) & 1;
        ct_fp12_sqr(f, f);
        i = 0;
        while i < n fuel 4 {
            let tb = bl_lb[i];
            if tb == 0 {
                ml_dbl(PAIR_T + 6 * i, l, PAIR_P + 2 * i);
            } else {
                bl_line(l, tb + BL_LSZ * li, PAIR_P + 2 * i);
            }
            bp_fp12_mul_line(f, l);
            if bit == 1 {
                if tb == 0 {
                    ml_add(PAIR_T + 6 * i, l, PAIR_Q + 4 * i, PAIR_P + 2 * i);
                } else {
                    bl_line(l, tb + BL_LSZ * (li + 1), PAIR_P + 2 * i);
                }
                bp_fp12_mul_line(f, l);
            }
            i = i + 1;
        }
        li = li + 1 + bit;
    }
    i = 0;
    while i < 4 fuel 4 {
        bl_lb[i] = 0;
        i = i + 1;
    }
    return 0;
}

// d = a^e, e a public raw exponent slot; bits nbits-1 .. 0 scanned.
@slots(fe, d, a, e)
@pre(d < BFP_NS12 && a < BFP_NS12 && e < NSLOT && nbits <= 384)
fn fp12_pow(d: u64, a: u64, e: u64, nbits: u64) -> u64 {
    let r = T_FE;
    let b = T_FE + 12;
    ct_fp12_copy(b, a);
    ct_fp12_one(r);
    let k = nbits;
    while k > 0 fuel 384 {
        k = k - 1;
        ct_fp12_sqr(r, r);
        if ((fe[e * NL + k / BFP_LW] >> (k % BFP_LW)) & 1) == 1 {
            ct_fp12_mul(r, r, b);
        }
    }
    ct_fp12_copy(d, r);
    return 0;
}

// Number of significant bits of a raw slot.
@slots(fe, a)
fn fp_raw_bits(a: u64) -> u64 {
    let n = 0;
    let k = 0;
    while k < 384 fuel 384 {
        if ((fe[a * NL + k / BFP_LW] >> (k % BFP_LW)) & 1) == 1 {
            n = k + 1;
        }
        k = k + 1;
    }
    return n;
}

var pair_cbits: u64;
var pair_xbits: u64;

// Exact final exponentiation. Hard part: c (x + p)(x^2 + p^2 - 1) + 1 with
// c = (x - 1)^2 / 3 = (|x| + 1) y, y = (|x| + 1) / 3 (x = -|x|, conj is
// the inverse in the cyclotomic subgroup).
@slots(fe, d, f)
@pre(d < BFP_NS12 && f < BFP_NS12)
fn final_exp(d: u64, f: u64) -> u64 {
    let f2 = T_FE + 24;
    let a = T_FE + 36;
    let b = T_FE + 48;
    let t = T_FE + 60;
    bp_final_easy(f2, f);
    // a = (f2^|x| f2)^y = f2^c
    bp_cyc_pow(a, f2, BLS_ABSX);
    ct_fp12_mul(a, a, f2);
    bp_cyc_pow_naf(a, a, BLS_Y3);
    // b = a^(x + p)
    bp_cyc_pow(b, a, BLS_ABSX);
    ct_fp12_conj(b, b);
    ct_fp12_frob(t, a, 1);
    ct_fp12_mul(b, b, t);
    // a = b^(x^2 + p^2 - 1)
    bp_cyc_pow(a, b, BLS_ABSX);
    bp_cyc_pow(a, a, BLS_ABSX);
    ct_fp12_frob(t, b, 2);
    ct_fp12_mul(a, a, t);
    ct_fp12_conj(t, b);
    ct_fp12_mul(a, a, t);
    ct_fp12_mul(d, a, f2);
    return 0;
}

// d = (final_exp f)^3, cheaper (no dense exponent; Hayashida-Hayasaka-
// Teruya chain for 3 (p^4 - p^2 + 1) / r = (x-1)^2 (x+p)(x^2+p^2-1) + 3).
// d == 1 exactly when final_exp(f) == 1 (3 does not divide r), so
// product-of-pairings checks use it.
@slots(fe, d, f)
@pre(d < BFP_NS12 && f < BFP_NS12)
fn final_exp_cube(d: u64, f: u64) -> u64 {
    let r = T_FE + 24;
    let y0 = T_FE + 36;
    let y1 = T_FE + 48;
    let y2 = T_FE + 60;
    bp_final_easy(r, f);
    bp_cyc_sqr(y0, r);
    // y1 = r^(x - 1)
    bp_cyc_pow(y1, r, BLS_ABSX);
    ct_fp12_mul(y1, y1, r);
    ct_fp12_conj(y1, y1);
    // y1 = r^((x - 1)^2)
    bp_cyc_pow(y2, y1, BLS_ABSX);
    ct_fp12_mul(y1, y1, y2);
    ct_fp12_conj(y1, y1);
    // y1 = y1^(x + p)
    bp_cyc_pow(y2, y1, BLS_ABSX);
    ct_fp12_conj(y2, y2);
    ct_fp12_frob(y1, y1, 1);
    ct_fp12_mul(y1, y1, y2);
    ct_fp12_mul(r, r, y0);
    // y1 = y1^(x^2 + p^2 - 1)
    bp_cyc_pow(y0, y1, BLS_ABSX);
    bp_cyc_pow(y2, y0, BLS_ABSX);
    ct_fp12_frob(y0, y1, 2);
    ct_fp12_conj(y1, y1);
    ct_fp12_mul(y1, y1, y2);
    ct_fp12_mul(y1, y1, y0);
    ct_fp12_mul(d, r, y1);
    return 0;
}

// 1 if prod_i e(P_i, Q_i) == 1 for the n pairs loaded at PAIR_P / PAIR_Q.
fn pairing_check_multi(n: u64) -> u64 {
    miller_multi(T_VF, n);
    final_exp_cube(T_VF, T_VF);
    return ct_fp12_eq(T_VF, S_FP12ONE);
}


// d = e(P, Q) for affine P (2 slots) and Q (4 slots), not infinity.
@slots(fe, d, p, q)
@pre(d < BFP_NS12 && p < BFP_NS2 && q < BFP_NS4)
fn pairing(d: u64, p: u64, q: u64) -> u64 {
    ct_fp_copy(PAIR_P, p);
    ct_fp_copy(PAIR_P + 1, p + 1);
    ct_fp2_copy(PAIR_Q, q);
    ct_fp2_copy(PAIR_Q + 2, q + 2);
    miller_multi(T_VF, 1);
    final_exp(d, T_VF);
    return 0;
}

// MinSig verify: sig is a raw slot (48-byte compressed G1), pk two raw slots
// (96-byte compressed G2), h the affine G1 point H(m). Returns 1 if
// e(sig, g2) == e(H(m), pk), checked as e(-sig, g2) e(H(m), pk) == 1.
@slots(fe, sig, pkey, h)
@pre(sig < NSLOT && pkey < BFP_NS2 && h < BFP_NS2)
fn minsig_verify(sig: u64, pkey: u64, h: u64) -> u64 {
    let lt = bls_pk_lines(pkey);
    if lt == 0 {
        return 0;
    }
    return minsig_verify_lines(sig, lt, h);
}

// minsig_verify with the key given as its line table (bls_pk_lines): the
// G2 side of both pairings comes from precomputed lines.
@slots(fe, sig, h)
@pre(sig < NSLOT && h < BFP_NS2)
fn minsig_verify_lines(sig: u64, lt: u64, h: u64) -> u64 {
    let s = T_VF + 12;
    let w = T_VF + 24;
    if g1_decompress(s, sig) != 1 {
        return 0;
    }
    ct_g1_from_affine(w, s);
    if g1_in_subgroup(w) == 0 {
        return 0;
    }
    ct_fp_copy(PAIR_P, s);
    ct_fp_neg(PAIR_P + 1, s + 1);
    ct_fp_copy(PAIR_P + 2, h);
    ct_fp_copy(PAIR_P + 3, h + 1);
    bl_lb[0] = bl_gen_lines();
    bl_lb[1] = lt;
    return pairing_check_multi(2);
}

@slots(fe, 12) const S_FP12ONE = 960;

fn pairing_init() -> u64 {
    ct_fp_to_mont(S_G2GEN, K_G2X0);
    ct_fp_to_mont(S_G2GEN + 1, K_G2X1);
    ct_fp_to_mont(S_G2GEN + 2, K_G2Y0);
    ct_fp_to_mont(S_G2GEN + 3, K_G2Y1);
    ct_fp12_one(S_FP12ONE);
    pair_cbits = fp_raw_bits(K_C);
    pair_xbits = fp_raw_bits(K_ABSX);
    return 0;
}
