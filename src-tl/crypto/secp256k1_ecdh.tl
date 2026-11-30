// Constant-time secp256k1 scalar multiplication for ECDH (devp2p's ECIES,
// net/ecies.tl): k * P for a secret k and any point P on the curve, and
// k * G.
//
// Build: crypto/secp256k1.tl crypto/secp256k1_ecdh.tl (after rt.tl).
// API (arena addresses of big-endian bytes; points are 64 bytes X || Y):
//   ecdh_mul(k32, p64, out64) -> 1 | 0   out = k * P (P = G when p64 is
//       0); 0 when k is not in [1, n-1] or P is not on the curve (both
//       public outcomes), and then out is not written
//
// A Montgomery ladder over all 256 bits of k (top bit first, whatever k's
// length), with the scalar's bit selecting a masked swap of the two ladder
// points; each step is one complete addition and one complete doubling in
// homogeneous projective coordinates (Renes, Costello and Batina 2016,
// algorithms 7 and 9 for a = 0, b3 = 21), which have no exceptional cases,
// so the ladder's start at infinity, a doubling of infinity and the last
// steps need no branch. The affine result is one Fermat inversion
// (ct_k6_inv). Everything after ecdh_mul's public checks is ct_ and runs on
// secp256k1.tl's ct_k6_* field layer; ctlint and ctx86 check it.
//
// k6 slots 16..36 of the point temporaries K6_T (16..39), which the
// variable-time point layer (ecrecover) uses only inside its own calls;
// 37..39 hold secp256k1_jit.tl's p, n and argument words, which a cleared
// p would turn into an endless inversion.
// skf slots 505..507 (secp256k1_sign.tl stops at 504).

@slots(k6v, 3, K6_T) const EH_R0 = 16;     // ladder point R0: X, Y, Z
@slots(k6v, 3, K6_T) const EH_R1 = 19;     // R1
@slots(k6v, 2, K6_T) const EH_P = 22;      // the input point P: x, y
@slots(k6v, 1, K6_T) const EH_B3 = 25;     // 3 b = 21
@slots(k6v, 5, K6_T) const EH_T = 26;      // t0 .. t4 at 26 .. 30
@slots(k6v, 3, K6_T) const EH_O = 31;      // a formula's X3, Y3, Z3 at 31 .. 33
@slots(k6v, 1, K6_T) const EH_K = 34;      // the scalar (four 64-bit limbs, little-endian)
@slots(k6v, 1, K6_T) const EH_ZI = 35;
@slots(k6v, 1, K6_T) const EH_X = 36;
@slots(k6v, 1, K6_T) const EH_Y = 34;      // the scalar's slot, once the ladder is done
@slots(skf, 1) const EH_SK = 505;    // skf: the scalar, then the affine x and y
@slots(skf, 1) const EH_SX = 506;
@slots(skf, 1) const EH_SY = 507;

// Big-endian 32 bytes at arena address a -> skf slot d.
// ct-public: d a
@slots(skf, d)
@span(a, 32)
fn ct_ecdh_load_be(d: u64, a: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = a + (28 - 4 * k);
        skf[d * 8 + k] = (load8(o) << 24) | (load8(o + 1) << 16) | (load8(o + 2) << 8) | load8(o + 3);
        k = k + 1;
    }
    return 0;
}

// skf slot s -> big-endian 32 bytes at arena address a.
// ct-public: s a
@slots(skf, s)
@span(a, 32)
fn ct_ecdh_store_be(s: u64, a: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = a + (28 - 4 * k);
        let x = skf[s * 8 + k];
        store8(o, (x >> 24) & 255);
        store8(o + 1, (x >> 16) & 255);
        store8(o + 2, (x >> 8) & 255);
        store8(o + 3, x & 255);
        k = k + 1;
    }
    return 0;
}

// Swap the points at k6 slots a and b (three coordinates each) when
// flag is 1, by mask.
@slots(k6v, a, b)
// ct-public: a b
fn ct_ecdh_cswap(a: u64, b: u64, flag: u64) -> u64 {
    let m = wsub(0, flag);
    let i = 0;
    while i < 12 fuel 12 {
        let x = k6v[a * 4 + i];
        let y = k6v[b * 4 + i];
        let t = (x ^ y) & m;
        k6v[a * 4 + i] = x ^ t;
        k6v[b * 4 + i] = y ^ t;
        i = i + 1;
    }
    return 0;
}

// d = a + b (complete; RCB algorithm 7, a = 0): 12M + 2 m3b; d may be a
// or b.
@slots(k6v, d, a, b)
// ct-public: d a b
fn ct_ecdh_add(d: u64, a: u64, b: u64) -> u64 {
    let t0 = EH_T;
    let t1 = EH_T + 1;
    let t2 = EH_T + 2;
    let t3 = EH_T + 3;
    let t4 = EH_T + 4;
    let x3 = EH_O;
    let y3 = EH_O + 1;
    let z3 = EH_O + 2;
    ct_k6_mul(t0, a, b);
    ct_k6_mul(t1, a + 1, b + 1);
    ct_k6_mul(t2, a + 2, b + 2);
    ct_k6_add(t3, a, a + 1);
    ct_k6_add(t4, b, b + 1);
    ct_k6_mul(t3, t3, t4);
    ct_k6_add(t4, t0, t1);
    ct_k6_sub(t3, t3, t4);
    ct_k6_add(t4, a + 1, a + 2);
    ct_k6_add(x3, b + 1, b + 2);
    ct_k6_mul(t4, t4, x3);
    ct_k6_add(x3, t1, t2);
    ct_k6_sub(t4, t4, x3);
    ct_k6_add(x3, a, a + 2);
    ct_k6_add(y3, b, b + 2);
    ct_k6_mul(x3, x3, y3);
    ct_k6_add(y3, t0, t2);
    ct_k6_sub(y3, x3, y3);
    ct_k6_add(x3, t0, t0);
    ct_k6_add(t0, x3, t0);
    ct_k6_mul(t2, EH_B3, t2);
    ct_k6_add(z3, t1, t2);
    ct_k6_sub(t1, t1, t2);
    ct_k6_mul(y3, EH_B3, y3);
    ct_k6_mul(x3, t4, y3);
    ct_k6_mul(t2, t3, t1);
    ct_k6_sub(x3, t2, x3);
    ct_k6_mul(y3, y3, t0);
    ct_k6_mul(t1, t1, z3);
    ct_k6_add(y3, t1, y3);
    ct_k6_mul(t0, t0, t3);
    ct_k6_mul(z3, z3, t4);
    ct_k6_add(z3, z3, t0);
    ct_k6_copy(d, x3);
    ct_k6_copy(d + 1, y3);
    ct_k6_copy(d + 2, z3);
    return 0;
}

// d = 2a (complete; RCB algorithm 9, a = 0): 6M + 2S + 1 m3b; d may be a.
@slots(k6v, d, a)
// ct-public: d a
fn ct_ecdh_dbl(d: u64, a: u64) -> u64 {
    let t0 = EH_T;
    let t1 = EH_T + 1;
    let t2 = EH_T + 2;
    let x3 = EH_O;
    let y3 = EH_O + 1;
    let z3 = EH_O + 2;
    ct_k6_sqr(t0, a + 1);
    ct_k6_add(z3, t0, t0);
    ct_k6_add(z3, z3, z3);
    ct_k6_add(z3, z3, z3);
    ct_k6_mul(t1, a + 1, a + 2);
    ct_k6_sqr(t2, a + 2);
    ct_k6_mul(t2, EH_B3, t2);
    ct_k6_mul(x3, t2, z3);
    ct_k6_add(y3, t0, t2);
    ct_k6_mul(z3, t1, z3);
    ct_k6_add(t1, t2, t2);
    ct_k6_add(t2, t1, t2);
    ct_k6_sub(t0, t0, t2);
    ct_k6_mul(y3, t0, y3);
    ct_k6_add(y3, x3, y3);
    ct_k6_mul(t1, a, a + 1);
    ct_k6_mul(x3, t0, t1);
    ct_k6_add(x3, x3, x3);
    ct_k6_copy(d, x3);
    ct_k6_copy(d + 1, y3);
    ct_k6_copy(d + 2, z3);
    return 0;
}

// EH_X, EH_Y = k * P for the scalar at EH_K and the affine point at EH_P:
// 256 ladder steps from R0 = infinity, R1 = P.
fn ct_ecdh_ladder() -> u64 {
    ct_k6_add(EH_B3, K6_B7, K6_B7);
    ct_k6_add(EH_B3, EH_B3, K6_B7);
    ct_k6_copy(EH_R0, K6_ZERO);
    ct_k6_copy(EH_R0 + 1, K6_ONE);
    ct_k6_copy(EH_R0 + 2, K6_ZERO);
    ct_k6_copy(EH_R1, EH_P);
    ct_k6_copy(EH_R1 + 1, EH_P + 1);
    ct_k6_copy(EH_R1 + 2, K6_ONE);
    let sw = 0;
    let i = 0;
    while i < 256 fuel 256 {
        let j = 255 - i;
        let b = (k6v[EH_K * 4 + (j >> 6)] >> (j & 63)) & 1;
        ct_ecdh_cswap(EH_R0, EH_R1, sw ^ b);
        sw = b;
        ct_ecdh_add(EH_R1, EH_R0, EH_R1);
        ct_ecdh_dbl(EH_R0, EH_R0);
        i = i + 1;
    }
    ct_ecdh_cswap(EH_R0, EH_R1, sw);
    ct_k6_inv(EH_ZI, EH_R0 + 2);
    ct_k6_mul(EH_X, EH_R0, EH_ZI);
    ct_k6_mul(EH_Y, EH_R0 + 1, EH_ZI);
    return 0;
}

// The multiplication with the scalar in skf slot EH_SK and P at EH_P;
// writes the affine result to out64, then clears the scalar and the
// ladder's secret state.
// ct-public: out64
@span(out64, 64)
fn ct_ecdh_mul(out64: u64) -> u64 {
    ct_k6_from32(EH_K, EH_SK);
    ct_ecdh_ladder();
    ct_k6_to32(EH_SX, EH_X);
    ct_k6_to32(EH_SY, EH_Y);
    ct_ecdh_store_be(EH_SX, out64);
    ct_ecdh_store_be(EH_SY, out64 + 32);
    ct_sk_copy(EH_SK, SK_ZERO);
    let i = 0;
    while i < 21 fuel 21 {
        ct_k6_copy(EH_R0 + i, K6_ZERO);
        i = i + 1;
    }
    return 0;
}

// 1 when the affine point at EH_P is on the curve (y^2 = x^3 + 7).
fn ct_ecdh_on_curve() -> u64 {
    let t = EH_T;
    let u = EH_T + 1;
    ct_k6_sqr(t, EH_P);
    ct_k6_mul(t, t, EH_P);
    ct_k6_add(t, t, K6_B7);
    ct_k6_sqr(u, EH_P + 1);
    ct_k6_sub(t, t, u);
    let z = k6v[t * 4] | k6v[t * 4 + 1] | k6v[t * 4 + 2] | k6v[t * 4 + 3];
    return ((z | wsub(0, z)) >> 63) ^ 1;
}

// The point at p64 into skf slots EH_SX and EH_SY. ecdh_mul's API
// passes a 64-byte point or 0 (for G), and calls this only when p64 is
// not 0, a fact a @span cannot state.
// ct-public: p64
@trusted("p64 is ecdh_mul's nonzero point argument: 64 caller-owned bytes")
fn ct_ecdh_load_pt(p64: u64) -> u64 {
    ct_ecdh_load_be(EH_SX, p64);
    ct_ecdh_load_be(EH_SY, p64 + 32);
    return 0;
}

// out64 = k * P (P = G when p64 is 0): 1, or 0 when k is not in [1, n-1]
// or P is not a point of the curve (coordinates below p, on the curve).
// Only those two public outcomes decide a branch.
// ct-secret: k32
// ct-entry
// ct-public: k32 p64 out64
@span(k32, 32, out64, 64)
fn ecdh_mul(k32: u64, p64: u64, out64: u64) -> u64 {
    // ct-trusted: the curve's public constants, once
    sk_init();
    if p64 == 0 {
        ct_k6_from32(EH_P, SK_GX);
        ct_k6_from32(EH_P + 1, SK_GY);
    } else {
        ct_ecdh_load_pt(p64);
        // ct-declassify: the point is public
        let inr = ct_sk_lt(EH_SX, SK_P) & ct_sk_lt(EH_SY, SK_P);
        if inr == 0 {
            return 0;
        }
        ct_k6_from32(EH_P, EH_SX);
        ct_k6_from32(EH_P + 1, EH_SY);
        // ct-declassify: the point is public
        let on = ct_ecdh_on_curve();
        if on == 0 {
            return 0;
        }
    }
    ct_ecdh_load_be(EH_SK, k32);
    // ct-declassify: the key's validity is the result
    let valid = (1 ^ ct_sk_iszero(EH_SK)) & ct_sk_lt(EH_SK, SK_N);
    if valid == 0 {
        ct_sk_copy(EH_SK, SK_ZERO);
        return 0;
    }
    ct_ecdh_mul(out64);
    return 1;
}
