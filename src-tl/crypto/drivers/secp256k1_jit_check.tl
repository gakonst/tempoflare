// Differential checks of secp256k1_jit.tl's generated code against the tl0
// reference in secp256k1.tl (built into src-tl/tests/crypto_secp256k1.tl
// after crypto/secp256k1_jit.tl): field mul, square, k squarings, add and
// inversion mod p, Montgomery mul and inversion mod n, on edge operands
// (0, 1, p - 1, 2^255, limbs of all ones, ...) and pseudo-random ones;
// doubling, mixed and Jacobian additions on random points, including the
// doubling and infinity cases the generated code hands back to the tl0
// code; and ecrecover on crafted inputs (zero and n as the hash, results at
// infinity, GLV split edges: u1, u2 in {0, 1, lambda, n - lambda, n - 1,
// 2^128, ...}). sjc_main() prints "jit checks <ok> <total>" and returns
// 0 when every check passes. Test code: not constant time.

// skf scratch for the scalar checks.
@slots(skf, 16) const SJC_S = 200;
var sjc_ok: u64;
var sjc_total: u64;
var sjc_rng: u64;
var sjc_lab: [u8; 16] = "jit checks ";
var sjc_bad: [u8; 16] = "bad check ";

fn sjc_next() -> u64 {
    let x = sjc_rng;
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    sjc_rng = x;
    return x;
}

fn sjc_check(c: u64, id: u64) -> u64 {
    sjc_total = wadd(sjc_total, 1);
    if c {
        sjc_ok = wadd(sjc_ok, 1);
        return 1;
    }
    let i = 0;
    while i < 16 && sjc_bad[i] != 0 fuel 16 {
        put(sjc_bad[i]);
        i = i + 1;
    }
    put_num(id);
    put('\n');
    return 0;
}

// Edge field elements (index e < 16) and random ones below p into slot d.
@slots(k6v, d)
fn sjc_edge(d: u64, e: u64) -> u64 {
    let o = SK_ONES;
    let p0 = 18446744069414583343;
    if e == 0 { return k6_set(d, 0, 0, 0, 0); }
    if e == 1 { return k6_set(d, 1, 0, 0, 0); }
    if e == 2 { return k6_set(d, 2, 0, 0, 0); }
    if e == 3 { return k6_set(d, p0 - 1, o, o, o); }
    if e == 4 { return k6_set(d, p0 - 2, o, o, o); }
    if e == 5 { return k6_set(d, 0, 0, 0, 9223372036854775808); }
    if e == 6 { return k6_set(d, o, o, o, 9223372036854775807); }
    if e == 7 { return k6_set(d, o, 0, 0, 0); }
    if e == 8 { return k6_set(d, o, o, 0, 0); }
    if e == 9 { return k6_set(d, 0, 0, 0, o); }
    if e == 10 { return k6_set(d, K6_C, 0, 0, 0); }
    if e == 11 { return k6_set(d, p0 - K6_C, o, o, o); }
    if e == 12 { return k6_set(d, 0, o, o, o); }
    if e == 13 { return k6_set(d, p0 - 1, o, o, 0); }
    if e == 14 { return k6_set(d, 4294968272, 1, 0, 0); }
    if e == 15 { return k6_set(d, o, o, o, o - 1); }
    let x3 = sjc_next();
    if (e & 1) == 0 {
        x3 = x3 >> (sjc_next() & 63);
    }
    k6_set(d, sjc_next(), sjc_next(), sjc_next(), x3);
    if k6v[d * 4 + 3] == SK_ONES && k6v[d * 4 + 2] == SK_ONES && k6v[d * 4 + 1] == SK_ONES && k6v[d * 4] >= p0 {
        k6v[d * 4] = 5;
    }
    return 0;
}

// Scalars mod n: slot d of k6n (edge index e < 8, else random below n).
fn sjc_nedge(d: u64, e: u64) -> u64 {
    let x0 = sjc_next();
    let x1 = sjc_next();
    let x2 = sjc_next();
    let x3 = sjc_next() >> 1;
    if e == 0 { x0 = 1; x1 = 0; x2 = 0; x3 = 0; }
    if e == 1 { x0 = K6N_0 - 1; x1 = K6N_1; x2 = K6N_2; x3 = K6N_3; }
    if e == 2 { x0 = 2; x1 = 0; x2 = 0; x3 = 0; }
    if e == 3 { x0 = K6N_0 - 2; x1 = K6N_1; x2 = K6N_2; x3 = K6N_3; }
    if e == 4 { x0 = SK_ONES; x1 = SK_ONES; x2 = SK_ONES; x3 = 0; }
    if e == 5 { x0 = 0; x1 = 0; x2 = 1; x3 = 0; }
    if e == 6 { x0 = 0; x1 = 0; x2 = 0; x3 = 9223372036854775808; }
    if e == 7 { x0 = SK_ONES; x1 = 0; x2 = 0; x3 = 0; }
    k6n[d * 4] = x0;
    k6n[d * 4 + 1] = x1;
    k6n[d * 4 + 2] = x2;
    k6n[d * 4 + 3] = x3;
    return 0;
}

// Field and scalar routines. Slots K6_V + 0..3 (k6v), k6n 3..7.
fn sjc_field(n: u64) -> u64 {
    let a = K6_V;
    let b = K6_V + 1;
    let d1 = K6_V + 2;
    let d2 = K6_V + 3;
    let i = 0;
    while i < n fuel 100000 {
        sjc_edge(a, i & 31);
        sjc_edge(b, (i >> 5) & 31);
        if i >= 1024 {
            sjc_edge(a, 16 + (i & 15));
            sjc_edge(b, 16 + ((i >> 4) & 15));
        }
        k6_vmul(d1, a, b);
        ct_k6_mul(d2, a, b);
        sjc_check(k6_eq(d1, d2), 1);
        k6_vsqn(d1, a, 1);
        ct_k6_sqr(d2, a);
        sjc_check(k6_eq(d1, d2), 2);
        if (i & 7) == 0 {
            k6_vsqn(d1, b, 1 + (i & 15));
            ct_k6_sqn(d2, b, 1 + (i & 15));
            sjc_check(k6_eq(d1, d2), 3);
        }
        if k6_iszero(a) == 0 && (i & 3) == 0 {
            k6_vinv(d1, a);
            ct_k6_inv(d2, a);
            sjc_check(k6_eq(d1, d2), 4);
        }
        // mod n: Montgomery product and inverse
        sjc_nedge(3, i & 15);
        sjc_nedge(4, (i >> 4) & 15);
        if (i & 3) == 1 {
            let j = 0;
            while j < 8 fuel 8 {
                skf[SJC_S * 8 + j] = (k6n[3 * 4 + (j >> 1)] >> (32 * (j & 1))) & SK_M32;
                j = j + 1;
            }
            k6_scinv(SJC_S + 1, SJC_S);
            let save = k6j_binv;
            k6j_binv = 0;
            k6_scinv(SJC_S + 2, SJC_S);
            k6j_binv = save;
            sjc_check(ct_sk_eq(SJC_S + 1, SJC_S + 2), 6);
        }
        i = i + 1;
    }
    return 0;
}

// Jacobian slots p, q represent the same point (or both infinity).
@slots(k6v, p, q)
fn sjc_same(p: u64, q: u64) -> u64 {
    let t = K6_V + 10;
    let u = K6_V + 11;
    let zp = K6_V + 12;
    let zq = K6_V + 13;
    let pinf = k6_iszero(p + 2);
    let qinf = k6_iszero(q + 2);
    if pinf == 1 || qinf == 1 {
        return pinf == qinf;
    }
    ct_k6_sqr(zp, p + 2);
    ct_k6_sqr(zq, q + 2);
    ct_k6_mul(t, p, zq);
    ct_k6_mul(u, q, zp);
    if k6_eq(t, u) == 0 {
        return 0;
    }
    ct_k6_mul(zp, zp, p + 2);
    ct_k6_mul(zq, zq, q + 2);
    ct_k6_mul(t, p + 1, zq);
    ct_k6_mul(u, q + 1, zp);
    return k6_eq(t, u);
}

// Slot d.. = the affine G-table point j as Jacobian scaled by a random z.
@slots(k6v, d)
fn sjc_point(d: u64, j: u64) -> u64 {
    let z = K6_V + 14;
    let z2 = K6_V + 15;
    let e = K6_GTAB + 4 * j;
    sjc_edge(z, 16 + (j & 15));
    if k6_iszero(z) == 1 {
        k6_set(z, 3, 0, 0, 0);
    }
    ct_k6_sqr(z2, z);
    ct_k6_mul(d, e, z2);
    ct_k6_mul(z2, z2, z);
    ct_k6_mul(d + 1, e + 2, z2);
    ct_k6_copy(d + 2, z);
    return 0;
}

// Point routines: k6_pdbl / k6_pmadd / k6_pjadd (generated code, falling
// back to the tl0 code) against k6_dbl / k6_madd / k6_jadd. Slots K6_V + 4..9.
fn sjc_points(n: u64) -> u64 {
    let p = K6_V + 4;
    let q = K6_V + 7;
    let i = 0;
    while i < n fuel 10000 {
        let j = i & 63;
        let k = (i * 7 + 3) & 63;
        sjc_point(p, j);
        k6_pdbl(q, p);
        k6_dbl(p, p);
        sjc_check(sjc_same(p, q), 10);
        // mixed: random, equal (doubling) and opposite (infinity) points
        let w = 0;
        while w < 3 fuel 3 {
            let jw = k;
            let yo = 2;
            if w > 0 {
                jw = j;
                if w == 2 {
                    yo = 3;
                }
            }
            let e = K6_GTAB + 4 * jw;
            let y = e + yo;
            sjc_point(K6_ACC, j);
            k6_inf = 0;
            k6_pmadd(e, y);
            let inf1 = k6_inf;
            ct_k6_copy(q, K6_ACC);
            ct_k6_copy(q + 1, K6_ACC + 1);
            ct_k6_copy(q + 2, K6_ACC + 2);
            sjc_point(K6_ACC, j);
            k6_inf = 0;
            k6_madd(e, y);
            sjc_check(inf1 == k6_inf, 11);
            if k6_inf == 0 {
                sjc_check(sjc_same(K6_ACC, q), 12);
            }
            // Jacobian: the same additions with the addend scaled
            sjc_point(p, k);
            if w > 0 {
                sjc_point(p, j);
                if w == 2 {
                    ct_k6_neg(p + 1, p + 1);
                }
            }
            sjc_point(K6_ACC, j);
            k6_inf = 0;
            k6_pjadd(p, p + 1, p + 2);
            inf1 = k6_inf;
            ct_k6_copy(q, K6_ACC);
            ct_k6_copy(q + 1, K6_ACC + 1);
            ct_k6_copy(q + 2, K6_ACC + 2);
            sjc_point(K6_ACC, j);
            k6_inf = 0;
            k6_jadd(p, p + 1, p + 2);
            sjc_check(inf1 == k6_inf, 13);
            if k6_inf == 0 {
                sjc_check(sjc_same(K6_ACC, q), 14);
            }
            w = w + 1;
        }
        i = i + 1;
    }
    return 0;
}

// skf slot d = the scalar t r mod n with t = edge e (r in EC_R).
@slots(skf, d)
fn sjc_scalar(d: u64, e: u64) -> u64 {
    let t = SJC_S + 3;
    let j = 0;
    while j < 8 fuel 8 {
        skf[t * 8 + j] = 0;
        j = j + 1;
    }
    if e == 1 { skf[t * 8] = 1; }
    if e == 2 { ct_sk_copy(t, SK_LAM); }
    if e == 3 { ct_sc_sub(t, SK_ZERO, SK_LAM); }
    if e == 4 { ct_sc_sub(t, SK_ZERO, SK_ONE); }
    if e == 5 { skf[t * 8 + 4] = 1; }
    if e == 6 { ct_sk_copy(t, SK_NH); }
    if e == 7 { ct_sc_add(t, SK_NH, SK_ONE); }
    if e == 8 { skf[t * 8 + 4] = 1; ct_sc_sub(t, t, SK_ONE); }
    if e == 9 { ct_sc_add(t, SK_LAM, SK_ONE); }
    if e >= 10 {
        j = 0;
        while j < 8 fuel 8 {
            skf[t * 8 + j] = sjc_next() & SK_M32;
            j = j + 1;
        }
        skf[t * 8 + 7] = skf[t * 8 + 7] >> 1;
    }
    ct_sc_mul(d, t, EC_R);
    return 0;
}

var sjc_out: [u8; 64];
var sjc_in: [u8; 96];

// Slot a big-endian into ec_in at off.
fn sjc_store_in(a: u64, off: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = off + 28 - 4 * k;
        let x = skf[a * 8 + k];
        ec_in[o] = (x >> 24) & 255;
        ec_in[o + 1] = (x >> 16) & 255;
        ec_in[o + 2] = (x >> 8) & 255;
        ec_in[o + 3] = x & 255;
        k = k + 1;
    }
    return 0;
}

// One ecrecover on the generic and the generated code; 1 when they agree.
fn sjc_rec1(v: u64) -> u64 {
    let i = 0;
    while i < 96 fuel 96 {
        sjc_in[i] = ec_in[i];
        i = i + 1;
    }
    secp256k1_use_generic();
    let r0 = ecrecover_bytes(v);
    i = 0;
    while i < 64 fuel 64 {
        sjc_out[i] = ec_out[i];
        ec_in[i] = sjc_in[i];
        i = i + 1;
    }
    while i < 96 fuel 32 {
        ec_in[i] = sjc_in[i];
        i = i + 1;
    }
    secp256k1_use_jit();
    let r1 = ecrecover_bytes(v);
    if r0 != r1 {
        return 0;
    }
    i = 0;
    while i < 64 && r0 == 1 fuel 64 {
        if sjc_out[i] != ec_out[i] {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// ecrecover with R = G (r = Gx, v 27) and hash / s from slots: Q = r^-1
// (s - z) G, so u1 = -z / r, u2 = s / r take each edge pair; z = s gives
// infinity (a failed recovery on both paths).
fn sjc_recover(n: u64) -> u64 {
    sk_init();
    ct_sk_copy(EC_R, SK_GX);
    let zs = SJC_S + 4;
    let ss = SJC_S + 5;
    let i = 0;
    while i < n fuel 10000 {
        sjc_scalar(zs, i % 12);
        sjc_scalar(ss, (i / 12) % 12);
        ct_sc_sub(zs, SK_ZERO, zs);
        if ct_sk_iszero(ss) == 1 {
            skf[ss * 8] = 7;
        }
        if i % 13 == 5 {
            ct_sk_copy(zs, ss);
        }
        sjc_store_in(zs, 0);
        sjc_store_in(SK_GX, 32);
        sjc_store_in(ss, 64);
        sjc_check(sjc_rec1(27), 20);
        // the hash as n (reduced to 0) and as 2^256 - 1, recid 1
        if i % 17 == 0 {
            sjc_store_in(SK_N, 0);
            sjc_check(sjc_rec1(28), 21);
            let k = 0;
            while k < 32 fuel 32 {
                ec_in[k] = 255;
                k = k + 1;
            }
            sjc_check(sjc_rec1(28), 22);
        }
        i = i + 1;
    }
    return 0;
}

// ecrecover where the generated shamir loop meets an addition with h = 0
// below its first digit position and hands it back: R = +-32 G (r = x(32 G),
// whose y is odd: v 28 is 32 G, v 27 is -32 G), u1 = 2^10, u2 = 2^5 (+ 1), so
// the accumulator is 32 G at position 5 when R is added: a doubling (Q =
// 2048 G) and infinity (Q = -32 G, R's low digit added after it). u1 has
// one digit whatever the G window (8, or 12 with the large table). Each
// must reach the hand-back.
fn sjc_bail() -> u64 {
    sk_init();
    skf[EC_R * 8 + 0] = 0x07143e65;
    skf[EC_R * 8 + 1] = 0x75d0dbd4;
    skf[EC_R * 8 + 2] = 0x9904a61d;
    skf[EC_R * 8 + 3] = 0xdacffcb8;
    skf[EC_R * 8 + 4] = 0xe2f378ce;
    skf[EC_R * 8 + 5] = 0x47b6e054;
    skf[EC_R * 8 + 6] = 0x4fb5a22d;
    skf[EC_R * 8 + 7] = 0xd30199d7;
    let t = SJC_S + 3;
    let zs = SJC_S + 4;
    let ss = SJC_S + 5;
    let c = 0;
    while c < 2 fuel 2 {
        let j = 0;
        while j < 8 fuel 8 {
            skf[t * 8 + j] = 0;
            j = j + 1;
        }
        skf[t * 8] = 1024;
        ct_sc_mul(zs, t, EC_R);
        ct_sc_sub(zs, SK_ZERO, zs);
        skf[t * 8] = 32 + c;
        ct_sc_mul(ss, t, EC_R);
        sjc_store_in(zs, 0);
        sjc_store_in(EC_R, 32);
        sjc_store_in(ss, 64);
        let b0 = k6_nbail;
        sjc_check(sjc_rec1(28 - c), 23);
        let hit = 0;
        if k6_nbail == wadd(b0, 1) {
            hit = 1;
        }
        sjc_check(hit, 24 + c);
        c = c + 1;
    }
    return 0;
}

// All checks on the generated code (built here; kj_adx_off picks the plain
// mul forms).
// The mod-n split (the form secp256k1.tl had before its 64-bit exact one),
// for sjc_split.
// d = round(a * g / 2^384) (a, g < 2^256; the result is < 2^129).
@slots(skf, d, a, g)
fn sjc_mulshift(d: u64, a: u64, g: u64) -> u64 {
    ct_sk_mulraw(a, g);
    let v = sk_t[12] + (sk_t[11] >> 31);
    skf[d * 8] = v & SK_M32;
    let c = v >> 32;
    let i = 1;
    while i < 5 fuel 4 {
        v = sk_t[12 + i] + c;
        skf[d * 8 + i] = v & SK_M32;
        c = v >> 32;
        i = i + 1;
    }
    while i < 8 fuel 3 {
        skf[d * 8 + i] = 0;
        i = i + 1;
    }
    return 0;
}

// k = r1 + r2 * lambda (mod n), libsecp256k1's secp256k1_scalar_split_lambda;
// then each half is replaced by n - half when above n/2, its bit in the
// result (1 for r1, 2 for r2) saying the point must be negated. Both halves
// end up <= 2^128.
@slots(skf, k, r1, r2)
fn sjc_split_ref(k: u64, r1: u64, r2: u64) -> u64 {
    sjc_mulshift(SK_C1, k, SK_G1);
    sjc_mulshift(SK_C2, k, SK_G2);
    ct_sc_mul(SK_C1, SK_C1, SK_MB1);
    ct_sc_mul(SK_C2, SK_C2, SK_MB2);
    ct_sc_add(r2, SK_C1, SK_C2);
    ct_sc_mul(r1, r2, SK_LAM);
    ct_sc_sub(r1, k, r1);
    let neg = 0;
    if ct_sk_lt(SK_NH, r1) == 1 {
        ct_sc_sub(r1, SK_ZERO, r1);
        neg = 1;
    }
    if ct_sk_lt(SK_NH, r2) == 1 {
        ct_sc_sub(r2, SK_ZERO, r2);
        neg = neg | 2;
    }
    return neg;
}

// ec_split (exact, 64-bit) against the mod-n split on edge scalars (0, 1,
// n - 1, lambda, n - lambda, 2^255, ...) and random ones: same halves, same
// negation bits.
@slots(skf, k)
fn sjc_split1(k: u64) -> u64 {
    let f1 = ec_split(k, SJC_S + 11, SJC_S + 12);
    let f2 = sjc_split_ref(k, SJC_S + 13, SJC_S + 14);
    return sjc_check(f1 == f2 && ct_sk_eq(SJC_S + 11, SJC_S + 13) && ct_sk_eq(SJC_S + 12, SJC_S + 14), 8);
}

fn sjc_split(n: u64) -> u64 {
    sjc_split1(SK_LAM);
    ct_sc_sub(SJC_S + 10, SK_ZERO, SK_LAM);
    sjc_split1(SJC_S + 10);
    ct_sc_sub(SJC_S + 10, SK_ZERO, SK_NH);
    sjc_split1(SJC_S + 10);
    sjc_split1(SK_NH);
    let i = 0;
    while i < n fuel 100000 {
        sjc_nedge(3, i & 15);
        if i >= 64 {
            sjc_nedge(3, 8);
        }
        let j = 0;
        while j < 8 fuel 8 {
            skf[(SJC_S + 10) * 8 + j] = (k6n[3 * 4 + (j >> 1)] >> (32 * (j & 1))) & SK_M32;
            j = j + 1;
        }
        if (i & 32) != 0 {
            // full 256-bit scalars below n
            skf[(SJC_S + 10) * 8 + 7] = skf[(SJC_S + 10) * 8 + 7] | 0x80000000;
            if ct_sk_lt(SJC_S + 10, SK_N) == 0 {
                skf[(SJC_S + 10) * 8 + 7] = 0x7fffffff;
            }
        }
        sjc_split1(SJC_S + 10);
        i = i + 1;
    }
    return 0;
}

// Inversions mod p and mod n (the safegcd binv) against the tl0 ones on
// every edge, a = 2^k and 2^k - 1 for each k, and random operands: the
// variable-time step and batch count differ for each.
@slots(k6v, a)
fn sjc_inv1(a: u64) -> u64 {
    let d1 = K6_V + 2;
    let d2 = K6_V + 3;
    if k6_iszero(a) == 1 {
        return 0;
    }
    k6_vinv(d1, a);
    ct_k6_inv(d2, a);
    return sjc_check(k6_eq(d1, d2), 5);
}

fn sjc_ninv1() -> u64 {
    if (k6n[3 * 4] | k6n[3 * 4 + 1] | k6n[3 * 4 + 2] | k6n[3 * 4 + 3]) == 0 {
        return 0;
    }
    let j = 0;
    while j < 8 fuel 8 {
        skf[SJC_S * 8 + j] = (k6n[3 * 4 + (j >> 1)] >> (32 * (j & 1))) & SK_M32;
        j = j + 1;
    }
    k6_scinv(SJC_S + 1, SJC_S);
    let save = k6j_binv;
    k6j_binv = 0;
    k6_scinv(SJC_S + 2, SJC_S);
    k6j_binv = save;
    return sjc_check(ct_sk_eq(SJC_S + 1, SJC_S + 2), 7);
}

fn sjc_inv(n: u64) -> u64 {
    let a = K6_V;
    let k = 0;
    while k < 256 fuel 256 {
        let w = k >> 6;
        let i = 0;
        while i < 4 fuel 4 {
            k6v[a * 4 + i] = 0;
            k6n[3 * 4 + i] = 0;
            if i < w {
                k6v[a * 4 + i] = SK_ONES;
                k6n[3 * 4 + i] = SK_ONES;
            }
            i = i + 1;
        }
        // 2^k - 1, then 2^k
        k6v[a * 4 + w] = (1 << (k & 63)) - 1;
        k6n[3 * 4 + w] = (1 << (k & 63)) - 1;
        sjc_inv1(a);
        sjc_ninv1();
        i = 0;
        while i < 4 fuel 4 {
            k6v[a * 4 + i] = 0;
            k6n[3 * 4 + i] = 0;
            i = i + 1;
        }
        k6v[a * 4 + w] = 1 << (k & 63);
        k6n[3 * 4 + w] = 1 << (k & 63);
        sjc_inv1(a);
        sjc_ninv1();
        k = k + 1;
    }
    let i = 0;
    while i < n fuel 100000 {
        sjc_edge(a, i & 31);
        sjc_inv1(a);
        sjc_nedge(3, i & 15);
        sjc_ninv1();
        i = i + 1;
    }
    return 0;
}

// The global-Z R table (k6j_rtab2) against the one built an entry at a
// time, for R each G-table point: the same points (sjc_same), beta X and -Y
// beside them, and one Z.
var sjc_tab: [u64; 160];

fn sjc_tslot(d: u64, w: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        k6v[d * 4 + i] = sjc_tab[w + i];
        i = i + 1;
    }
    return 0;
}

fn sjc_rtab(n: u64) -> u64 {
    let t = K6_V + 10;
    let p = K6_V + 4;
    let q = K6_V + 7;
    let i = 0;
    while i < n fuel 64 {
        let g = K6_GTAB + 4 * i;
        ct_k6_copy(K6_RP, g);
        ct_k6_copy(K6_RP + 1, g + 2);
        ct_k6_copy(K6_RP + 2, K6_ONE);
        sjc_check(rt_call2(k6j_rtab2, 0, 0) == 0, 30);
        let j = 0;
        while j < 160 fuel 160 {
            sjc_tab[j] = k6v[K6_RTAB * 4 + j];
            j = j + 1;
        }
        j = 0;
        while j < 8 fuel 8 {
            let e = K6_RTAB + 5 * j;
            ct_k6_mul(t, e, K6_BETA);
            let ok = k6_eq(t, e + 1);
            ct_k6_neg(t, e + 2);
            ok = ok & k6_eq(t, e + 3) & k6_eq(e + 4, K6_RTAB + 4);
            sjc_check(ok, 31);
            j = j + 1;
        }
        k6_pdbl(K6_RD, K6_RP);
        ct_k6_copy(K6_ACC, K6_RP);
        ct_k6_copy(K6_ACC + 1, K6_RP + 1);
        ct_k6_copy(K6_ACC + 2, K6_ONE);
        k6_inf = 0;
        k6_rtab(K6_RTAB);
        j = 1;
        while j < 8 fuel 7 {
            k6_pjadd(K6_RD, K6_RD + 1, K6_RD + 2);
            k6_rtab(K6_RTAB + 5 * j);
            j = j + 1;
        }
        j = 0;
        while j < 8 fuel 8 {
            let e = K6_RTAB + 5 * j;
            ct_k6_copy(p, e);
            ct_k6_copy(p + 1, e + 2);
            ct_k6_copy(p + 2, e + 4);
            sjc_tslot(q, 20 * j);
            sjc_tslot(q + 1, 20 * j + 8);
            sjc_tslot(q + 2, 20 * j + 16);
            sjc_check(sjc_same(p, q), 32);
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}

// Lazy operands inside the generated entries: an addition whose h is p
// (u2 = x1 + p against x1, both the same residue) must bail as h = 0 does,
// leaving K6_ACC as it was. x1 < 2^32 + 977, so x1 + p is below 2^256; the
// products by Z = 1 keep it unreduced.
fn sjc_lazy() -> u64 {
    let pt = K6_V + 10;
    let k = 0;
    while k < 8 fuel 8 {
        let x1 = 1 + 977 * k + (k << 28);
        let a = K6_ACC * 4;
        k6v[a] = x1;
        k6v[a + 1] = 0;
        k6v[a + 2] = 0;
        k6v[a + 3] = 0;
        let i = 0;
        while i < 4 fuel 4 {
            k6v[a + 4 + i] = 0x1234567 * (i + 1) + k;
            i = i + 1;
        }
        ct_k6_copy(K6_ACC + 2, K6_ONE);
        let b = pt * 4;
        k6v[b] = x1 + 18446744069414583343;
        k6v[b + 1] = SK_ONES;
        k6v[b + 2] = SK_ONES;
        k6v[b + 3] = SK_ONES;
        i = 0;
        while i < 4 fuel 4 {
            k6v[b + 4 + i] = 0x7654321 * (i + 3) + k;
            i = i + 1;
        }
        ct_k6_copy(pt + 2, K6_ONE);
        sjc_check(rt_call2(k6j_madd, wadd(k6j_vbase, 32 * pt), wadd(k6j_vbase, 32 * (pt + 1))) == 1, 40);
        sjc_check(k6v[a] == x1 && k6v[a + 1] == 0 && k6v[a + 8] == 1, 41);
        k6v[156] = wadd(k6j_vbase, 32 * (pt + 2));
        sjc_check(rt_call2(k6j_jadd, wadd(k6j_vbase, 32 * pt), wadd(k6j_vbase, 32 * (pt + 1))) == 1, 42);
        sjc_check(k6v[a] == x1 && k6v[a + 1] == 0 && k6v[a + 8] == 1, 43);
        k = k + 1;
    }
    return 0;
}

fn sjc_main() -> u64 {
    sjc_rng = 0x9e3779b97f4a7c15;
    if secp256k1_use_jit() != 1 {
        return 2;
    }
    sjc_field(3000);
    sjc_inv(1024);
    sjc_split(4096);
    sjc_points(256);
    sjc_rtab(64);
    sjc_recover(300);
    sjc_bail();
    sjc_lazy();
    let i = 0;
    while i < 16 && sjc_lab[i] != 0 fuel 16 {
        put(sjc_lab[i]);
        i = i + 1;
    }
    put_num(sjc_ok);
    put(' ');
    put_num(sjc_total);
    put('\n');
    flush();
    return sjc_ok != sjc_total;
}
