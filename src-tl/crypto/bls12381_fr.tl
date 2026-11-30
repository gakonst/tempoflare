// BLS12-381 scalar field Fr and threshold signature recovery in tl0.
//
// Fr (r = 0x73eda753...00000001, 255 bits) elements live in fe slots like
// Fp, but use only the low 4 limbs of 64 bits (limbs 4, 5 are zero), in
// Montgomery form x * 2^256 mod r. A raw (from_mont) Fr slot is therefore a
// valid raw scalar slot for ct_g1_mul / ct_g2_mul.
//
// Threshold recovery follows commonware's bls12381 threshold scheme
// (Simplex bls12381_threshold, Mode::NonZeroCounter): participant i holds
// the share f(i + 1); partial signatures sigma_i = f(i + 1) H(m) in G1
// (MinSig) combine to f(0) H(m) = sum_i lambda_i sigma_i with the Lagrange
// coefficients at 0, lambda_i = prod_{j != i} x_j / (x_j - x_i). Indices
// and partial signatures are public, so recovery may branch.
//
//   fr_init()                      (called by h2c_init)
//   ct_fr_add/sub/mul(d, a, b), ct_fr_inv(d, a), ct_fr_to_mont/from_mont
//   fr_from_u64(d, v)              Montgomery Fr slot from a u64
//   th_lagrange0(n)                lambda_i at TH_LAM + i for x = th_x[i]
//   threshold_recover(d, n)        d (projective G1) = sum lambda_i sigma_i
//       with sigma_i affine at TH_SIG + 2 i; returns 0 on repeated or zero x
//   threshold_recover_bytes(d, n)  same from 48-byte compressed partials as
//       raw slots at TH_CSIG + i (participant index th_idx[i], x = idx + 1);
//       d gets the compressed recovered signature (raw slot). Returns 1 on
//       success, 0 on a bad encoding, a point outside G1 or repeated index.

const FR_R0 = 18446744069414584321;
const FR_R1 = 6034159408538082302;
const FR_R2 = 3691218898639771653;
const FR_R3 = 8353516859464449352;
@slots(fe, 30) const FR_T = 1200;
@slots(fe, 18) const TH_ACC = 1230;
const TH_MAX = 256;
@slots(fe, 512) const TH_SIG = 2048;
@slots(fe, 256) const TH_LAM = 2600;
@slots(fe, 256) const TH_XS = 2900;
@slots(fe, 256) const TH_CSIG = 3200;

var th_x: [u64; 256];
var th_idx: [u64; 256];

@total fn fr_init() -> u64 {
    return 0;
}

// d = x - r if x = (r0..r3) >= r, else x (x < 2r); limbs 4, 5 cleared.
// ct-public: d
@slots(fe, d)
@pre(d < NSLOT)
fn ct_fr_fin(d: u64, r0: u64, r1: u64, r2: u64, r3: u64) -> u64 {
    let s0 = sbb(r0, FR_R0, 0);
    let s1 = sbb(r1, FR_R1, carry());
    let s2 = sbb(r2, FR_R2, carry());
    let s3 = sbb(r3, FR_R3, carry());
    let k = wsub(0, carry());
    let dd = d * NL;
    fe[dd + 0] = (r0 & k) | (s0 & not(k));
    fe[dd + 1] = (r1 & k) | (s1 & not(k));
    fe[dd + 2] = (r2 & k) | (s2 & not(k));
    fe[dd + 3] = (r3 & k) | (s3 & not(k));
    fe[dd + 4] = 0;
    fe[dd + 5] = 0;
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < NSLOT && a < NSLOT && b < NSLOT)
fn ct_fr_add(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * NL;
    let bo = b * NL;
    let r0 = adc(fe[ao + 0], fe[bo + 0], 0);
    let r1 = adc(fe[ao + 1], fe[bo + 1], carry());
    let r2 = adc(fe[ao + 2], fe[bo + 2], carry());
    let r3 = adc(fe[ao + 3], fe[bo + 3], carry());
    ct_fr_fin(d, r0, r1, r2, r3);
    return 0;
}

// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < NSLOT && a < NSLOT && b < NSLOT)
fn ct_fr_sub(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * NL;
    let bo = b * NL;
    let r0 = sbb(fe[ao + 0], fe[bo + 0], 0);
    let r1 = sbb(fe[ao + 1], fe[bo + 1], carry());
    let r2 = sbb(fe[ao + 2], fe[bo + 2], carry());
    let r3 = sbb(fe[ao + 3], fe[bo + 3], carry());
    let k = wsub(0, carry());
    let dd = d * NL;
    fe[dd + 0] = adc(r0, FR_R0 & k, 0);
    fe[dd + 1] = adc(r1, FR_R1 & k, carry());
    fe[dd + 2] = adc(r2, FR_R2 & k, carry());
    fe[dd + 3] = adc(r3, FR_R3 & k, carry());
    fe[dd + 4] = 0;
    fe[dd + 5] = 0;
    return 0;
}

// Montgomery product d = a b / 2^256 mod r (a, b < r; d may alias a or b).
// ct-public: d a b
@slots(fe, d, a, b)
@pre(d < NSLOT && a < NSLOT && b < NSLOT)
fn ct_fr_mul(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * NL;
    let bo = b * NL;
    let a0 = fe[ao + 0];
    let a1 = fe[ao + 1];
    let a2 = fe[ao + 2];
    let a3 = fe[ao + 3];
    let b0 = fe[bo + 0];
    let b1 = fe[bo + 1];
    let b2 = fe[bo + 2];
    let b3 = fe[bo + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = 0;
    let hi = 0;
    let m0 = 0;
    let m1 = 0;
    let m2 = 0;
    let m3 = 0;
    lo = wmul(a0, b0);
    hi = mulhi(a0, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m0 = wmul(c0, FR_PINV);
    lo = wmul(m0, FR_R0);
    hi = mulhi(m0, FR_R0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b1);
    hi = mulhi(a0, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b0);
    hi = mulhi(a1, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, FR_R1);
    hi = mulhi(m0, FR_R1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m1 = wmul(c0, FR_PINV);
    lo = wmul(m1, FR_R0);
    hi = mulhi(m1, FR_R0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b2);
    hi = mulhi(a0, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b1);
    hi = mulhi(a1, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b0);
    hi = mulhi(a2, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, FR_R2);
    hi = mulhi(m0, FR_R2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, FR_R1);
    hi = mulhi(m1, FR_R1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m2 = wmul(c0, FR_PINV);
    lo = wmul(m2, FR_R0);
    hi = mulhi(m2, FR_R0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, b3);
    hi = mulhi(a0, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b2);
    hi = mulhi(a1, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b1);
    hi = mulhi(a2, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b0);
    hi = mulhi(a3, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, FR_R3);
    hi = mulhi(m0, FR_R3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, FR_R2);
    hi = mulhi(m1, FR_R2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, FR_R1);
    hi = mulhi(m2, FR_R1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m3 = wmul(c0, FR_PINV);
    lo = wmul(m3, FR_R0);
    hi = mulhi(m3, FR_R0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a1, b3);
    hi = mulhi(a1, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b2);
    hi = mulhi(a2, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b1);
    hi = mulhi(a3, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, FR_R3);
    hi = mulhi(m1, FR_R3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, FR_R2);
    hi = mulhi(m2, FR_R2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, FR_R1);
    hi = mulhi(m3, FR_R1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a2, b3);
    hi = mulhi(a2, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b2);
    hi = mulhi(a3, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, FR_R3);
    hi = mulhi(m2, FR_R3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, FR_R2);
    hi = mulhi(m3, FR_R2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a3, b3);
    hi = mulhi(a3, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, FR_R3);
    hi = mulhi(m3, FR_R3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r3 = c0;
    ct_fr_fin(d, r0, r1, r2, r3);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fr_to_mont(d: u64, a: u64) -> u64 {
    ct_fr_mul(d, a, H_K + HK_FR_R2);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fr_from_mont(d: u64, a: u64) -> u64 {
    ct_fr_mul(d, a, S_RAW1);
    return 0;
}

// d = a^(r-2) (all 256 exponent bits scanned). Uses FR_T, FR_T+1.
// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fr_inv(d: u64, a: u64) -> u64 {
    ct_fr_to_mont(FR_T, S_RAW1);
    let i = 0;
    while i < 4 fuel 4 {
        let w = fe[(H_K + HK_FR_RM2) * NL + 3 - i];
        let k = 0;
        while k < 64 fuel 64 {
            ct_fr_mul(FR_T, FR_T, FR_T);
            ct_fr_mul(FR_T + 1, FR_T, a);
            ct_fp_select(FR_T, (w >> (63 - k)) & 1, FR_T + 1, FR_T);
            k = k + 1;
        }
        i = i + 1;
    }
    ct_fp_copy(d, FR_T);
    return 0;
}

@slots(fe, d)
@pre(d < NSLOT)
fn fr_from_u64(d: u64, v: u64) -> u64 {
    fp_zero_raw(d);
    fe[d * NL] = v;
    ct_fr_to_mont(d, d);
    return 0;
}

// bls4 slot ranges: TH_PRE 6656..6911 (batch-inversion prefix products,
// then the raw MSM scalars), TH_BKT 6912..7103 (64 G1 buckets), TH_MSMT
// 7104..7115 (MSM accumulators).
@slots(fe, 256) const TH_PRE = 6656;
@slots(fe, 192) const TH_BKT = 6912;
@slots(fe, 12) const TH_MSMT = 7104;

// Lagrange coefficients at 0 for x = th_x[0..n] into TH_LAM + i:
// lambda_i = P / (x_i prod_{j != i} (x_j - x_i)) with P = prod_j x_j, the
// n denominators inverted together (Montgomery's trick: one ct_fr_inv).
fn th_lagrange0(n: u64) -> u64 {
    if n > TH_MAX || n == 0 {
        return 0;
    }
    let i = 0;
    while i < n fuel 256 {
        if th_x[i] == 0 {
            return 0;
        }
        let j = 0;
        while j < i fuel 256 {
            if th_x[j] == th_x[i] {
                return 0;
            }
            j = j + 1;
        }
        fr_from_u64(TH_XS + i, th_x[i]);
        i = i + 1;
    }
    let pp = FR_T + 2;
    let den = FR_T + 3;
    let t = FR_T + 4;
    let inv = FR_T + 5;
    ct_fr_to_mont(pp, S_RAW1);
    i = 0;
    while i < n fuel 256 {
        ct_fr_mul(pp, pp, TH_XS + i);
        ct_fp_copy(den, TH_XS + i);
        let j = 0;
        while j < n fuel 256 {
            if j != i {
                ct_fr_sub(t, TH_XS + j, TH_XS + i);
                ct_fr_mul(den, den, t);
            }
            j = j + 1;
        }
        ct_fp_copy(TH_LAM + i, den);
        if i == 0 {
            ct_fp_copy(TH_PRE, den);
        } else {
            ct_fr_mul(TH_PRE + i, TH_PRE + i - 1, den);
        }
        i = i + 1;
    }
    ct_fr_inv(inv, TH_PRE + n - 1);
    i = n - 1;
    while i > 0 fuel 256 {
        ct_fr_mul(t, inv, TH_PRE + i - 1);
        ct_fr_mul(inv, inv, TH_LAM + i);
        ct_fr_mul(TH_LAM + i, t, pp);
        i = i - 1;
    }
    ct_fr_mul(TH_LAM, inv, pp);
    return 1;
}

// c bits of the raw slot k from bit pos (bits past 255 read as 0).
@slots(fe, k)
@pre(k < NSLOT && pos < 1024 && c <= 8)
fn th_bits(k: u64, pos: u64, c: u64) -> u64 {
    let v = 0;
    let b = 0;
    while b < c fuel 8 {
        let q = pos + b;
        if q < 256 {
            v = v | (fp_raw_bit(k, q) << b);
        }
        b = b + 1;
    }
    return v;
}

// d = sum_i k_i P_i (projective) for public affine P_i at TH_SIG + 2 i and
// public raw scalars k_i < 2^255 at TH_PRE + i (Pippenger: c-bit windows,
// 2^c - 1 buckets, running-sum bucket reduction).
@slots(fe, d)
@pre(d < BFP_NS3 && n <= TH_MAX)
fn g1_msm_pub(d: u64, n: u64) -> u64 {
    // c minimizing ceil(255 / c) (n + 2^(c+1)) for n <= TH_MAX.
    // w = ceil(255 / c) windows, set with c so the prover sees w <= 128.
    let c = 5;
    let w = 51;
    if n < 96 {
        c = 4;
        w = 64;
    }
    if n < 32 {
        c = 3;
        w = 85;
    }
    if n < 12 {
        c = 2;
        w = 128;
    }
    let nb = 1 << c;
    let acc = TH_MSMT;
    let run = TH_MSMT + 3;
    let sum = TH_MSMT + 6;
    let q = TH_MSMT + 9;
    ct_g1_set_inf(acc);
    while w > 0 fuel 128 {
        w = w - 1;
        let k = 0;
        while k < c fuel 8 {
            ct_g1_dbl(acc, acc);
            k = k + 1;
        }
        let b = 1;
        while b < nb fuel 64 {
            ct_g1_set_inf(TH_BKT + 3 * b);
            b = b + 1;
        }
        let i = 0;
        while i < n fuel 256 {
            // v < 2^c <= 32: the mask keeps it and bounds the bucket slot.
            let v = th_bits(TH_PRE + i, w * c, c) & 31;
            if v != 0 {
                ct_g1_from_affine(q, TH_SIG + 2 * i);
                ct_g1_add(TH_BKT + 3 * v, TH_BKT + 3 * v, q);
            }
            i = i + 1;
        }
        ct_g1_set_inf(run);
        ct_g1_set_inf(sum);
        b = nb - 1;
        while b > 0 fuel 64 {
            ct_g1_add(run, run, TH_BKT + 3 * b);
            ct_g1_add(sum, sum, run);
            b = b - 1;
        }
        ct_g1_add(acc, acc, sum);
    }
    ct_g1_copy(d, acc);
    return 0;
}

@slots(fe, d)
@pre(d < BFP_NS3 && n <= TH_MAX)
fn threshold_recover(d: u64, n: u64) -> u64 {
    if th_lagrange0(n) == 0 {
        return 0;
    }
    let i = 0;
    while i < n fuel 256 {
        ct_fr_from_mont(TH_PRE + i, TH_LAM + i);
        i = i + 1;
    }
    g1_msm_pub(TH_ACC, n);
    ct_g1_copy(d, TH_ACC);
    return 1;
}

@slots(fe, d)
@pre(d < NSLOT)
fn threshold_recover_bytes(d: u64, n: u64) -> u64 {
    if n > TH_MAX {
        return 0;
    }
    let w = TH_ACC + 12;
    let i = 0;
    while i < n fuel 256 {
        if g1_decompress(TH_SIG + 2 * i, TH_CSIG + i) != 1 {
            return 0;
        }
        ct_g1_from_affine(w, TH_SIG + 2 * i);
        if g1_in_subgroup(w) == 0 {
            return 0;
        }
        th_x[i] = wadd(th_idx[i], 1);
        i = i + 1;
    }
    if threshold_recover(w, n) == 0 {
        return 0;
    }
    let inf = ct_g1_to_affine(TH_ACC + 16, w);
    g1_compress(d, TH_ACC + 16, inf);
    return 1;
}

