// BLS12-381 hash_to_G1 (RFC 9380, suite BLS12381G1_XMD:SHA-256_SSWU_RO_)
// and MinSig verification over message bytes, in tl0.
//
// Build after bls12381_h2c_consts.tl, crypto/sha256.tl and the other
// bls12381_*.tl files; call h2c_init() after bls_init/curve_init/
// pairing_init. Messages, DSTs and outputs are byte strings at arena
// addresses. Hashing to the curve works on public data (messages being
// signed or verified), so this file branches; it calls the ct_ field and
// group code where that is the natural primitive.
//
//   expand_message_xmd(msg, mlen, dst, dlen, n, out)   n <= 8160 bytes; out
//       must have room for ceil(n/32)*32 bytes; dlen <= 255.
//   hash_to_field_g1(d, msg, mlen, dst, dlen)          u0, u1 at slots d, d+1
//   map_to_curve_g1(d, u)                              affine E1 point (iso
//       mapped, not cofactor-cleared) at d, d+1
//   h2c_clear_affine(d, q)                             affine h_eff q at d, d+1
//       for a projective E1 point q (one Jacobian chain over h_eff on the
//       generated code, bls12381_jit.tl's h2c_mul_jac, and one inversion);
//       returns 1 if that is infinity
//   hash_to_g1(d, msg, mlen, dst, dlen)                affine H(m) at d, d+1
//   minsig_verify_msg(sig, pk, msg, mlen)              commonware MinSig
//       verify (DST BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_) of the
//       exact message bytes; sig/pk raw compressed slots as minsig_verify.
//   minsig_verify_ns(sig, pk, ns, nslen, msg, mlen)    same over commonware's
//       union_unique(ns, msg) = varint(nslen) || ns || msg.
//
// A denominator of the isogeny map is zero only with probability ~2^-380;
// that case (which RFC 9380 maps to the identity) is not special-cased.

@slots(fe, 64) const H_K = 1024;
@slots(fe, 64, H_K) const H_KR = 1024;
@slots(fe, 45) const H_T = 1100;
@slots(fe, 12) const H_P = 1160;
// sqrt(-Z) (h2c_init) and the powers xd^j of map_to_curve_g1_proj.
@slots(fe, 1) const H_SQMZ = 1145;
// h2c_to_affine_pub's 1/Z.
@slots(fe, 1) const H_ZI = 1156;
@slots(fe, 16) const H_XDP = 12808;
// the two map outputs of h2c_q (projective)
@slots(fe, 6) const H_Q = 1172;
// Slots 15104..15359 (bls12381_fp.tl): the Jacobian chains' temps (H_JT,
// 16), Z^2 and Z^3 of their base (H_JP, 4), their state with its counter
// (H_JS, 7) and base (H_JB, 6), the constants 2^256 R^2 (H_KX) and -8
// (H_K8N), and bls12381_h2c_g2.tl's map output and temps (H2G_Q, 6 at
// 15144; H2G_C, H2G_MT .. 15183).
@slots(fe, 16) const H_JT = 15104;
@slots(fe, 4) const H_JP = 15120;
@slots(fe, 7) const H_JS = 15124;
@slots(fe, 6) const H_JB = 15132;
@slots(fe, 1) const H_KX = 15140;
@slots(fe, 1) const H_K8N = 15141;

// the address of h2c_b (below 2^47), for the consensus code's mem_at spans
var h2c_buf: u64;
// h2c scratch: [0, 64) zeros (never written), [64, 96) b0, [96, 128)
// b0 ^ b_{i-1}, [128, 144) small byte strings, [256, 512) hash_to_field
// uniform bytes, [512, 528) varint scratch.
var h2c_b: [u8; 1024];
var h2c_dstpop: u64;
var h2c_ready: u64;
// SHA-256 state after the 64 zero bytes that open expand_message_xmd's b0
var h2c_mid: [u64; 8];
var bls_dst_pop: [u8; 43] = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";

// Raw value of h2c constant k into slot d.
@slots(fe, d)
@pre(d < NSLOT && k < HK_COUNT)
fn h2c_load_k(d: u64, k: u64) -> u64 {
    fp_zero_raw(d);
    let i = 0;
    while i < 96 fuel 96 {
        fp_push_hex(d, hexval(bls_hkhex[k * 96 + i]));
        i = i + 1;
    }
    return 0;
}

@trusted("init: h2c_buf is h2c_b's address; one arena_alloc buffer (arena_alloc halts when the arena is full), 43 DST bytes into h2c_dstpop's 64")
fn h2c_init() -> u64 {
    let i = 0;
    while i < HK_COUNT fuel 64 {
        h2c_load_k(H_K + i, i);
        i = i + 1;
    }
    i = 0;
    while i < HK_NMONT fuel 64 {
        ct_fp_to_mont(H_K + i, H_K + i);
        i = i + 1;
    }
    ct_fp_neg(H_SQMZ, H_K + HK_Z);
    ct_fp_sqrt_cand(H_SQMZ, H_SQMZ);
    fr_init();
    ct_fp_to_mont(H_KX, H_K + HK_M256);
    ct_fp_add(H_K8N, S_ONE, S_ONE);
    ct_fp_add(H_K8N, H_K8N, H_K8N);
    ct_fp_add(H_K8N, H_K8N, H_K8N);
    ct_fp_neg(H_K8N, H_K8N);
    h2c_buf = bufaddr(h2c_b);
    h2c_dstpop = arena_alloc(64);
    sha256_init();
    sha256_update(h2c_buf, 64);
    i = 0;
    while i < 8 fuel 8 {
        h2c_mid[i] = s2h[i];
        i = i + 1;
    }
    i = 0;
    while i < 43 fuel 43 {
        store8(h2c_dstpop + i, bls_dst_pop[i]);
        i = i + 1;
    }
    h2c_ready = 1;
    return 0;
}

// expand_message_xmd over the concatenation of up to three pieces: n
// bytes at out (a last partial block is written byte by byte).
@span(a1, l1, a2, l2, a3, l3, dst, dlen, out, n)
@pre(n <= 8160 && dlen <= 255)
fn xmd3(a1: u64, l1: u64, a2: u64, l2: u64, a3: u64, l3: u64, dst: u64, dlen: u64, n: u64, out: u64) -> u64 {
    return xmd3_h(h2c_b, s2out, a1, l1, a2, l2, a3, l3, dst, dlen, n, out);
}

// xmd3 with its scratch hb (h2c_b) and SHA-256 digest so (s2out) as spans.
@span(hb, 1024, so, 32, a1, l1, a2, l2, a3, l3, dst, dlen, out, n)
@pre(n <= 8160 && dlen <= 255)
fn xmd3_h(hb: u64, so: u64, a1: u64, l1: u64, a2: u64, l2: u64, a3: u64, l3: u64, dst: u64, dlen: u64, n: u64, out: u64) -> u64 {
    let b0 = hb + 64;
    let bx = hb + 96;
    let sb = hb + 128;
    let ell = (n + 31) / 32;
    store8(sb, (n >> 8) & 255);
    store8(sb + 1, n & 255);
    store8(sb + 2, 0);
    store8(sb + 3, dlen);
    // sha256_init(); sha256_update(zb, 64) from the saved state
    sha256_init();
    let j = 0;
    while j < 8 fuel 8 {
        s2h[j] = h2c_mid[j];
        j = j + 1;
    }
    s2_total = 64;
    sha256_update(a1, l1);
    sha256_update(a2, l2);
    sha256_update(a3, l3);
    sha256_update(sb, 3);
    sha256_update(dst, dlen);
    sha256_update(sb + 3, 1);
    sha256_final();
    let q = 0;
    while q < 4 fuel 4 {
        store64(b0 + 8 * q, load64(so + 8 * q));
        q = q + 1;
    }
    let i = 1;
    while i <= ell fuel 255 {
        j = 0;
        while j < 32 fuel 4 {
            let prev = 0;
            if i > 1 {
                let po = (i - 2) * 32 + j;
                if po + 8 <= n {
                    prev = load64(out + po);
                }
            }
            store64(bx + j, load64(b0 + j) ^ prev);
            j = j + 8;
        }
        store8(sb + 4, i & 255);
        sha256_init();
        sha256_update(bx, 32);
        sha256_update(sb + 4, 1);
        sha256_update(dst, dlen);
        sha256_update(sb + 3, 1);
        sha256_final();
        q = 0;
        while q < 4 fuel 4 {
            let o = (i - 1) * 32 + 8 * q;
            let w = load64(so + 8 * q);
            if o + 8 <= n {
                store64(out + o, w);
            } else {
                let k = 0;
                while k < 8 fuel 8 {
                    let ok = o + k;
                    if ok < n {
                        store8(out + ok, (w >> (8 * k)) & 255);
                    }
                    k = k + 1;
                }
            }
            q = q + 1;
        }
        i = i + 1;
    }
    return 0;
}

@span(msg, mlen, dst, dlen, out, n)
@pre(n <= 8160 && dlen <= 255)
fn expand_message_xmd(msg: u64, mlen: u64, dst: u64, dlen: u64, n: u64, out: u64) -> u64 {
    return xmd3_h(h2c_b, s2out, msg, mlen, msg, 0, msg, 0, dst, dlen, n, out);
}

// expand_message_xmd of n <= 256 bytes into hb + 256 (hb: h2c_b).
@span(hb, 1024, msg, mlen, dst, dlen)
@pre(n <= 256 && dlen <= 255)
fn h2c_expand_u(hb: u64, msg: u64, mlen: u64, dst: u64, dlen: u64, n: u64) -> u64 {
    return xmd3_h(hb, s2out, msg, mlen, msg, 0, msg, 0, dst, dlen, n, hb + 256);
}

// Raw slot d = the nb big-endian bytes at addr (nb <= 48).
@span(addr, nb)
@slots(fe, d)
@pre(d < NSLOT && nb <= 48)
fn fp_raw_from_bytes(d: u64, addr: u64, nb: u64) -> u64 {
    fp_zero_raw(d);
    let i = 0;
    while i < nb fuel 48 {
        let b = load8(addr + i);
        fp_push_hex(d, b >> 4);
        fp_push_hex(d, b & 15);
        i = i + 1;
    }
    return 0;
}

// Raw slot d = the 32 big-endian bytes at addr.
@span(addr, 32)
@slots(fe, d)
@pre(d < NSLOT)
fn fp_raw_from_be32(d: u64, addr: u64) -> u64 {
    let j = 0;
    while j < 4 fuel 4 {
        let w = sha256_bswap2(load64(addr + 24 - 8 * j));
        fe[d * NL + j] = (w << 32) | (w >> 32);
        j = j + 1;
    }
    fe[d * NL + 4] = 0;
    fe[d * NL + 5] = 0;
    return 0;
}

// u0, u1 (Montgomery) at d, d+1 from 128 uniform bytes at ub: each 64-byte
// string hi || lo is hi 2^256 + lo, so its Montgomery form is one double
// product, hi (2^256 R^2) + lo R^2 over R (both halves < 2^256 < 2p).
@span(ub, 128)
@slots(fe, d)
@pre(d < BFP_NS2)
fn h2c_field_from_uniform(d: u64, ub: u64) -> u64 {
    let i = 0;
    while i < 2 fuel 2 {
        fp_raw_from_be32(H_T, ub + 64 * i);
        fp_raw_from_be32(H_T + 1, ub + 64 * i + 32);
        ct_fp_mul2(d + i, H_T, H_KX, H_T + 1, K_R2);
        i = i + 1;
    }
    return 0;
}

// h2c_field_from_uniform on the 128 bytes at hb + off (hb: h2c_b).
@span(hb, 1024)
@slots(fe, d)
@pre(d < BFP_NS2 && off <= 896)
fn h2c_field_u(d: u64, hb: u64, off: u64) -> u64 {
    return h2c_field_from_uniform(d, hb + off);
}

@span(msg, mlen, dst, dlen)
@slots(fe, d)
@pre(d < BFP_NS2 && dlen <= 255)
fn hash_to_field_g1(d: u64, msg: u64, mlen: u64, dst: u64, dlen: u64) -> u64 {
    h2c_expand_u(h2c_b, msg, mlen, dst, dlen, 128);
    return h2c_field_u(d, h2c_b, 256);
}

// sgn0 of a Montgomery Fp slot: parity of its canonical value.
@slots(fe, a)
@pre(a < NSLOT)
fn fp_sgn0(a: u64) -> u64 {
    ct_fp_from_mont(H_T + 2, a);
    return fe[(H_T + 2) * NL] & 1;
}

// Homogeneous Horner: d = sum_i k[base + i] xn^i xd^(n-1-i) over n
// coefficients, xd^j at H_XDP + j (d may not alias xn); each step one
// double product d xn + k[base + i] xd^(n-1-i).
@slots(fe, d, xn)
@pre(d < NSLOT && base < HK_COUNT && n >= 1 && n <= 16 && xn < NSLOT)
fn h2c_hpoly(d: u64, base: u64, n: u64, xn: u64) -> u64 {
    ct_fp_copy(d, H_K + base + n - 1);
    let i = n - 1;
    while i > 0 fuel 16 {
        i = i - 1;
        ct_fp_mul2(d, d, xn, H_K + base + i, H_XDP + n - 1 - i);
    }
    return 0;
}

// Simplified SWU onto E1' then the 11-isogeny to E1 (RFC 9380 6.6.2, 6.6.3)
// into the projective point d (3 slots), with no inversion: the straight-
// line SSWU of RFC 9380 F.2 with sqrt_ratio for p = 3 mod 4 (F.2.1.2, one
// exponentiation for both candidate roots) leaves x = xn / xd, and the
// isogeny is evaluated on (xn, xd) homogeneously. Inputs are public.
@slots(fe, d, u)
@pre(d < BFP_NS3 && u < NSLOT)
fn map_to_curve_g1_proj(d: u64, u: u64) -> u64 {
    let tv1 = H_T + 3;
    let tv2 = H_T + 4;
    let tv3 = H_T + 5;
    let tv4 = H_T + 6;
    let tv5 = H_T + 7;
    let tv6 = H_T + 8;
    let x = H_T + 9;
    let y = H_T + 10;
    let t = H_T + 11;
    let y1 = H_T + 12;
    ct_fp_sqr(tv1, u);
    ct_fp_mul(tv1, tv1, H_K + HK_Z);
    ct_fp_sqr(tv2, tv1);
    ct_fp_add(tv2, tv2, tv1);
    ct_fp_add(tv3, tv2, S_ONE);
    ct_fp_mul(tv3, tv3, H_K + HK_B);
    if ct_fp_is_zero(tv2) == 1 {
        ct_fp_copy(tv4, H_K + HK_Z);
    } else {
        ct_fp_neg(tv4, tv2);
    }
    ct_fp_mul(tv4, tv4, H_K + HK_A);
    ct_fp_sqr(tv2, tv3);
    ct_fp_sqr(tv6, tv4);
    ct_fp_mul(tv5, tv6, H_K + HK_A);
    ct_fp_add(tv2, tv2, tv5);
    ct_fp_mul(tv2, tv2, tv3);
    ct_fp_mul(tv6, tv6, tv4);
    ct_fp_mul(tv5, tv6, H_K + HK_B);
    ct_fp_add(tv2, tv2, tv5);
    // sqrt_ratio(tv2, tv6): y1 = u v (u v^3)^((p-3)/4)
    ct_fp_sqr(t, tv6);
    ct_fp_mul(tv5, tv2, tv6);
    ct_fp_mul(t, t, tv5);
    fp_pow_pub(y1, t, S_PM34);
    ct_fp_mul(y1, y1, tv5);
    ct_fp_sqr(t, y1);
    ct_fp_mul(t, t, tv6);
    if ct_fp_eq(t, tv2) == 1 {
        ct_fp_copy(x, tv3);
        ct_fp_copy(y, y1);
    } else {
        ct_fp_mul(y1, y1, H_SQMZ);
        ct_fp_mul(x, tv1, tv3);
        ct_fp_mul(y, tv1, u);
        ct_fp_mul(y, y, y1);
    }
    if fp_sgn0(u) != fp_sgn0(y) {
        ct_fp_neg(y, y);
    }
    // isogeny on x = xn / xd (xn = x, xd = tv4)
    ct_fp_copy(H_XDP, S_ONE);
    let j = 1;
    while j < 16 fuel 15 {
        ct_fp_mul(H_XDP + j, H_XDP + j - 1, tv4);
        j = j + 1;
    }
    let xn = H_T + 16;
    let xd = H_T + 17;
    let yn = H_T + 18;
    let yd = H_T + 19;
    h2c_hpoly(xn, HK_XNUM0, HK_XNUM_N, x);
    h2c_hpoly(xd, HK_XDEN0, HK_XDEN_N, x);
    ct_fp_mul(xd, xd, tv4);
    h2c_hpoly(yn, HK_YNUM0, HK_YNUM_N, x);
    h2c_hpoly(yd, HK_YDEN0, HK_YDEN_N, x);
    // (xn / xd, y yn / yd) = (xn yd : y yn xd : xd yd)
    ct_fp_mul(d, xn, yd);
    ct_fp_mul(t, y, yn);
    ct_fp_mul(d + 1, t, xd);
    ct_fp_mul(d + 2, xd, yd);
    return 0;
}

// map_to_curve_g1 as an affine point d, d+1.
@slots(fe, d, u)
@pre(d < BFP_NS2 && u < NSLOT)
fn map_to_curve_g1(d: u64, u: u64) -> u64 {
    map_to_curve_g1_proj(H_T + 20, u);
    ct_g1_to_affine(d, H_T + 20);
    return 0;
}

// d = k p (projective, 3 slots) for a public 64-bit k; d may alias p.
@slots(fe, d, p)
@pre(d < BFP_NS3 && p < BFP_NS3)
fn g1_mul_u64_pub(d: u64, p: u64, k: u64) -> u64 {
    let acc = H_P;
    let b = H_P + 3;
    ct_g1_copy(b, p);
    ct_g1_set_inf(acc);
    let i = 64;
    while i > 0 fuel 64 {
        i = i - 1;
        ct_g1_dbl(acc, acc);
        if ((k >> i) & 1) == 1 {
            ct_g1_add(acc, acc, b);
        }
    }
    ct_g1_copy(d, acc);
    return 0;
}

const H_EFF_G1 = 0xd201000000010001;

// Affine (x, y) of the projective point p into d, d+1 for public p (one
// variable-time exponentiation); returns 1 if p is infinity (then d = 0).
@slots(fe, d, p)
@pre(d < BFP_NS2 && p < BFP_NS3)
fn h2c_to_affine_pub(d: u64, p: u64) -> u64 {
    let zi = H_ZI;
    let inf = ct_fp_eq(p + 2, S_ZERO);
    ct_fp_inv(zi, p + 2);
    ct_fp_mul(d, p, zi);
    ct_fp_mul(d + 1, p + 1, zi);
    return inf;
}

// The sum of the two maps of u0, u1 (slots u, u+1), projective at d (3
// slots, not in H_Q..H_Q+5): H(m) before cofactor clearing. Clearing is
// linear, so a batch sums these with its coefficients and clears once.
@slots(fe, d, u)
@pre(d < BFP_NS3 && u < BFP_NS2)
fn h2c_q(d: u64, u: u64) -> u64 {
    map_to_curve_g1_proj(H_Q, u);
    map_to_curve_g1_proj(H_Q + 3, u + 1);
    ct_g1_add(d, H_Q, H_Q + 3);
    return 0;
}

// Affine H(m) at d, d+1 from u0, u1 at slots u, u+1; returns 1 if the
// result is the point at infinity (negligible probability).
@slots(fe, d, u)
@pre(d < BFP_NS2 && u < BFP_NS2)
fn h2c_finish(d: u64, u: u64) -> u64 {
    let q = H_P + 6;
    h2c_q(q, u);
    return h2c_clear_affine(d, q);
}

// ---- cofactor clearing on Jacobian coordinates ----

// d = a op b over Fp (lvl 1) or Fp2 (lvl 2): op 0 mul, 1 add, 2 sub, 3 sqr
// (b unused: callers pass H_NOB).
@slots(fe, 1, K_RAW) const H_NOB = 0;

@slots(fe, d, a, b)
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn h2c_fop(lvl: u64, op: u64, d: u64, a: u64, b: u64) -> u64 {
    if lvl == 1 {
        if op == 0 { return ct_fp_mul(d, a, b); }
        if op == 1 { return ct_fp_add(d, a, b); }
        if op == 2 { return ct_fp_sub(d, a, b); }
        return ct_fp_sqr(d, a);
    }
    if op == 0 { return ct_fp2_mul(d, a, b); }
    if op == 1 { return ct_fp2_add(d, a, b); }
    if op == 2 { return ct_fp2_sub(d, a, b); }
    return ct_fp2_sqr(d, a);
}

// Doubling dbl-2009-l (2M + 5S, a = 0) in place on the Jacobian point s
// (X, Y, Z: lvl slots each) over Fp (lvl 1) or Fp2 (lvl 2). Exact for every
// input (Z = 0 stays 0; neither curve has a point of order 2). Over Fp with
// D = 4 X Y^2 and each output one double product: M = X Y^2, E = 3 X^2,
// X3 = E^2 + (-8) M, Y3 = E (4M - X3) + (-8) Y^4, Z3 = 2 Y Z.
@slots(fe, s)
@pre(lvl >= 1 && lvl <= 2 && s < BFP_NS6)
fn h2c_jdbl_tl(lvl: u64, s: u64) -> u64 {
    if lvl == 1 {
        let t = H_JT;
        ct_fp_mul(t, s + 1, s + 2);
        ct_fp_add(s + 2, t, t);
        ct_fp_sqr(t + 1, s);
        ct_fp_sqr(t + 2, s + 1);
        ct_fp_sqr(t + 3, t + 2);
        ct_fp_mul(t + 4, s, t + 2);
        ct_fp_add(t + 5, t + 1, t + 1);
        ct_fp_add(t + 5, t + 5, t + 1);
        ct_fp_mul2(s, t + 5, t + 5, t + 4, H_K8N);
        ct_fp_add(t + 4, t + 4, t + 4);
        ct_fp_add(t + 4, t + 4, t + 4);
        ct_fp_sub(t + 4, t + 4, s);
        ct_fp_mul2(s + 1, t + 5, t + 4, t + 3, H_K8N);
        return 0;
    }
    let x = s;
    let y = s + lvl;
    let z = s + 2 * lvl;
    let t0 = H_JT;
    let t1 = H_JT + lvl;
    let t2 = H_JT + 2 * lvl;
    let t3 = H_JT + 3 * lvl;
    let t4 = H_JT + 4 * lvl;
    let t5 = H_JT + 5 * lvl;
    h2c_fop(lvl, 0, t5, y, z);
    h2c_fop(lvl, 1, z, t5, t5);
    h2c_fop(lvl, 3, t0, x, H_NOB);
    h2c_fop(lvl, 3, t1, y, H_NOB);
    h2c_fop(lvl, 3, t2, t1, H_NOB);
    h2c_fop(lvl, 1, t3, x, t1);
    h2c_fop(lvl, 3, t3, t3, H_NOB);
    h2c_fop(lvl, 2, t3, t3, t0);
    h2c_fop(lvl, 2, t3, t3, t2);
    h2c_fop(lvl, 1, t3, t3, t3);
    h2c_fop(lvl, 1, t4, t0, t0);
    h2c_fop(lvl, 1, t4, t4, t0);
    h2c_fop(lvl, 3, t5, t4, H_NOB);
    h2c_fop(lvl, 2, x, t5, t3);
    h2c_fop(lvl, 2, x, x, t3);
    h2c_fop(lvl, 2, t3, t3, x);
    h2c_fop(lvl, 0, y, t4, t3);
    h2c_fop(lvl, 1, t2, t2, t2);
    h2c_fop(lvl, 1, t2, t2, t2);
    h2c_fop(lvl, 1, t2, t2, t2);
    h2c_fop(lvl, 2, y, y, t2);
    return 0;
}

// Addition add-2007-bl (11M + 3S with Z2^2, Z2^3 given at pre, pre + lvl)
// of the Jacobian point b to the state s (X, Y, Z, then a counter in limb
// 0 of slot s + 3 lvl). The counter counts the additions whose Z3 came out
// 0 (an operand at infinity, or s = +-b), where the formula does not give
// the sum.
@slots(fe, s, b, pre)
@pre(lvl >= 1 && lvl <= 2 && s < BFP_NS7 && b < BFP_NS6 && pre < BFP_NS4)
fn h2c_jadd_tl(lvl: u64, s: u64, b: u64, pre: u64) -> u64 {
    let x1 = s;
    let y1 = s + lvl;
    let z1 = s + 2 * lvl;
    let t0 = H_JT;
    let t1 = H_JT + lvl;
    let t2 = H_JT + 2 * lvl;
    let t3 = H_JT + 3 * lvl;
    let t4 = H_JT + 4 * lvl;
    let t5 = H_JT + 5 * lvl;
    let t6 = H_JT + 6 * lvl;
    let t7 = H_JT + 7 * lvl;
    h2c_fop(lvl, 0, t0, x1, pre);
    h2c_fop(lvl, 3, t1, z1, H_NOB);
    h2c_fop(lvl, 0, t2, b, t1);
    h2c_fop(lvl, 0, t3, y1, pre + lvl);
    h2c_fop(lvl, 0, t4, b + lvl, z1);
    h2c_fop(lvl, 0, t4, t4, t1);
    h2c_fop(lvl, 2, t2, t2, t0);
    h2c_fop(lvl, 2, t4, t4, t3);
    h2c_fop(lvl, 1, t4, t4, t4);
    h2c_fop(lvl, 1, t5, t2, t2);
    h2c_fop(lvl, 3, t5, t5, H_NOB);
    h2c_fop(lvl, 0, t6, t2, t5);
    h2c_fop(lvl, 0, t0, t0, t5);
    h2c_fop(lvl, 0, t7, z1, b + 2 * lvl);
    h2c_fop(lvl, 0, t7, t7, t2);
    h2c_fop(lvl, 1, z1, t7, t7);
    h2c_fop(lvl, 3, t1, t4, H_NOB);
    h2c_fop(lvl, 2, t1, t1, t6);
    h2c_fop(lvl, 2, t1, t1, t0);
    h2c_fop(lvl, 2, x1, t1, t0);
    h2c_fop(lvl, 2, t0, t0, x1);
    h2c_fop(lvl, 0, t0, t4, t0);
    h2c_fop(lvl, 0, t3, t3, t6);
    h2c_fop(lvl, 1, t3, t3, t3);
    h2c_fop(lvl, 2, y1, t0, t3);
    let zero = ct_fp_is_zero(z1);
    if lvl == 2 {
        zero = zero & ct_fp_is_zero(z1 + 1);
    }
    // the count is at most 64 (one per addition): wadd never wraps
    fe[(s + 3 * lvl) * NL] = wadd(fe[(s + 3 * lvl) * NL], zero);
    return 0;
}

// h2c_mul_jac's tl0 body (bls12381_jit.tl dispatches): d = k b in Jacobian
// coordinates (d, then the counter in limb 0 of slot d + 3 lvl, as
// h2c_jadd_tl) for the Jacobian point b and the public 64-bit k, by one
// double-and-add chain from k's top bit; d must not alias b. Returns 1 when
// no addition was exceptional; then d is k b, and not infinity unless b is
// (an infinity met on the way shows as an exceptional addition, and
// doublings never reach it). Temps H_JT .. and H_JP ...
@slots(fe, d, b)
@pre(lvl >= 1 && lvl <= 2 && d < BFP_NS7 && b < BFP_NS6)
fn h2c_mul_jac_tl(lvl: u64, d: u64, b: u64, k: u64) -> u64 {
    let i = 0;
    let n = 3 * lvl;
    while i < n fuel 6 {
        ct_fp_copy(d + i, b + i);
        i = i + 1;
    }
    fe[(d + 3 * lvl) * NL] = 0;
    h2c_fop(lvl, 3, H_JP, b + 2 * lvl, H_NOB);
    h2c_fop(lvl, 0, H_JP + lvl, H_JP, b + 2 * lvl);
    i = 63;
    // k >= 1 at both callers; i > 0 only bounds the scan
    while i > 0 && ((k >> i) & 1) == 0 fuel 64 {
        i = i - 1;
    }
    while i > 0 fuel 64 {
        i = i - 1;
        h2c_jdbl_tl(lvl, d);
        if ((k >> i) & 1) == 1 {
            h2c_jadd_tl(lvl, d, b, H_JP);
        }
    }
    return fe[(d + 3 * lvl) * NL] == 0;
}

// d, d+1 = the affine h_eff q (RFC 9380 clear_cofactor, h_eff = 1 - x)
// for the projective E1 point q (public); returns 1 if that is infinity
// (d then 0), as h2c_to_affine_pub. One Jacobian chain over h_eff
// (h2c_mul_jac) and one inversion; the complete-formula chain when q is
// infinity or the Jacobian chain meets an exceptional addition (q of small
// order). q may be H_P + 6 (h2c_finish).
@slots(fe, d, q)
@pre(d < BFP_NS2 && q < BFP_NS3)
fn h2c_clear_affine(d: u64, q: u64) -> u64 {
    let b = H_JB;
    let s = H_JS;
    if ct_fp_is_zero(q + 2) == 0 {
        // Jacobian (X Z, Y Z^2, Z)
        ct_fp_mul(b, q, q + 2);
        ct_fp_sqr(b + 1, q + 2);
        ct_fp_mul(b + 1, b + 1, q + 1);
        ct_fp_copy(b + 2, q + 2);
        if h2c_mul_jac(1, s, b) == 1 {
            let zi = H_JT;
            ct_fp_inv(zi, s + 2);
            ct_fp_sqr(zi + 1, zi);
            ct_fp_mul(d, s, zi + 1);
            ct_fp_mul(zi + 1, zi + 1, zi);
            ct_fp_mul(d + 1, s + 1, zi + 1);
            return 0;
        }
    }
    ct_g1_copy(b, q);
    g1_mul_u64_pub(b, b, H_EFF_G1);
    return h2c_to_affine_pub(d, b);
}

@span(msg, mlen, dst, dlen)
@slots(fe, d)
@pre(d < BFP_NS2 && dlen <= 255)
fn hash_to_g1(d: u64, msg: u64, mlen: u64, dst: u64, dlen: u64) -> u64 {
    hash_to_field_g1(H_T + 30, msg, mlen, dst, dlen);
    return h2c_finish(d, H_T + 30);
}

@span(msg, mlen)
@slots(fe, sig, pkey)
@pre(sig < NSLOT && pkey < BFP_NS2)
fn minsig_verify_msg(sig: u64, pkey: u64, msg: u64, mlen: u64) -> u64 {
    hash_to_g1(H_T + 32, msg, mlen, bls_dst_pop, 43);
    return minsig_verify(sig, pkey, H_T + 32);
}

// commonware union_unique(ns, msg): LEB128 varint of nslen, ns, msg.
@span(ns, nslen, msg, mlen)
@slots(fe, sig, pkey)
@pre(sig < NSLOT && pkey < BFP_NS2)
fn minsig_verify_ns(sig: u64, pkey: u64, ns: u64, nslen: u64, msg: u64, mlen: u64) -> u64 {
    h2c_ns_u(h2c_b, ns, nslen, msg, mlen);
    h2c_field_u(H_T + 30, h2c_b, 256);
    h2c_finish(H_T + 32, H_T + 30);
    return minsig_verify(sig, pkey, H_T + 32);
}

// The 128 uniform bytes of union_unique(ns, msg) into hb + 256 (hb:
// h2c_b), the varint of nslen at hb + 512.
@span(hb, 1024, ns, nslen, msg, mlen)
fn h2c_ns_u(hb: u64, ns: u64, nslen: u64, msg: u64, mlen: u64) -> u64 {
    let vb = hb + 512;
    let v = nslen;
    let k = 0;
    while v >= 128 && k < 9 fuel 9 {
        store8(vb + k, (v & 127) | 128);
        v = v >> 7;
        k = k + 1;
    }
    store8(vb + k, v & 255);
    return xmd3_h(hb, s2out, vb, k + 1, ns, nslen, msg, mlen, bls_dst_pop, 43, 128, hb + 256);
}

