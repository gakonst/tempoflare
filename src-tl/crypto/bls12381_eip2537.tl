// EIP-2537 (Prague) BLS12-381 precompiles over byte buffers, in tl0.
//
// Build after every bls12381_*.tl file including bls12381_h2c_g2_consts.tl
// and bls12381_h2c_g2.tl (and crypto/sha256.tl); call bls2537_init() once
// (it runs bls_init/curve_init/pairing_init/h2c_init when h2c_init has not
// run yet, then h2g_init).
//
//   bls2537_call(op, in, n, out)   op = precompile address 0x0b..0x11; the
//       n input bytes at arena address in; writes the output at out and
//       returns its length (128, 256 or 32), or 0 on failure with ep_err:
//       1 bad input length, 2 bad field element (top 16 bytes not zero or
//       value >= p), 3 point not on its curve, 4 point not in the r-order
//       subgroup (MSM and pairing inputs only), 5 unknown op.
//   eip2537_k(op, n)               the pair count k of the gas formulas (n /
//       160, 288 or 384 for G1MSM, G2MSM, PAIRING; 1 otherwise)
//   ep_g1add/ep_g1msm/ep_g2add/ep_g2msm/ep_pairing/ep_map_g1/ep_map_g2
//       (in, n, out), the same per precompile.
//
// Encodings are EIP-2537's: an Fp element is 64 bytes big-endian with 16
// zero top bytes, Fp2 is c0 || c1, points are uncompressed x || y, and the
// point at infinity is all zeros. Inputs are public, so this file branches.
// MSM (vartime, after the subgroup test): GLV/GLS endomorphism split and
// interleaved width-4 wNAF (Straus) in batches, see the MSM section.
//
// Slots: E_T..E_T+39 temps, E_A..E_A+29 points, E_WIN.. the 16-entry window
// table of ep_g1_mul / ep_g2_mul (3500..3719), and the MSM tables and temps
// EM_TAB..EM_PP+5 (3900..6245), all owned by this file.

@slots(fe, 40) const E_T = 3500;
@slots(fe, 6) const E_A = 3540;
@slots(fe, 6) const E_ACC = 3546;
@slots(fe, 6) const E_PT = 3552;
@slots(fe, 12) const E_TMP = 3558;
@slots(fe, 12) const E_F = 3570;
@slots(fe, 12) const E_F2 = 3582;
@slots(fe, 120) const E_WIN = 3600;

var ep_err: u64;

fn bls2537_init() -> u64 {
    if h2c_ready == 0 {
        bls_init();
        curve_init();
        pairing_init();
        h2c_init();
    }
    if h2g_ready == 0 {
        h2g_init();
    }
    return 0;
}

// 64-byte Fp at addr into Montgomery slot d; 0 on a bad encoding.
@slots(fe, d)
@span(addr, 64) @pre(d < NSLOT)
fn ep_fp_in(d: u64, addr: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        if load8(addr + i) != 0 {
            return 0;
        }
        i = i + 1;
    }
    fp_raw_from_bytes(d, addr + 16, 48);
    if fp_raw_gt(K_P, d) == 0 {
        return 0;
    }
    ct_fp_to_mont(d, d);
    return 1;
}

// Montgomery slot a as a 64-byte Fp at addr.
@slots(fe, a)
@span(addr, 64) @pre(a < NSLOT)
fn ep_fp_out(addr: u64, a: u64) -> u64 {
    ct_fp_from_mont(E_T, a);
    let i = 0;
    while i < 16 fuel 16 {
        store8(addr + i, 0);
        i = i + 1;
    }
    let j = 0;
    while j < 48 fuel 48 {
        store8(addr + 16 + j, fp_raw_byte(E_T, 47 - j));
        j = j + 1;
    }
    return 0;
}

@span(addr, n) @pre(n <= 256)
fn ep_zero(addr: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 256 {
        store8(addr + i, 0);
        i = i + 1;
    }
    return 0;
}

// 128-byte G1 point at addr into projective d (3 slots); 0 with ep_err set
// on a bad element or a point off the curve.
@slots(fe, d)
@span(addr, 128) @pre(d < BFP_NS3)
fn ep_g1_in(d: u64, addr: u64) -> u64 {
    let a = E_T + 1;
    if ep_fp_in(a, addr) == 0 || ep_fp_in(a + 1, addr + 64) == 0 {
        ep_err = 2;
        return 0;
    }
    if ct_fp_is_zero(a) == 1 && ct_fp_is_zero(a + 1) == 1 {
        ct_g1_set_inf(d);
        return 1;
    }
    if g1_on_curve(a) == 0 {
        ep_err = 3;
        return 0;
    }
    ct_g1_from_affine(d, a);
    return 1;
}

@slots(fe, p)
@span(addr, 128) @pre(p < BFP_NS3)
fn ep_g1_out(addr: u64, p: u64) -> u64 {
    let a = E_T + 3;
    if ct_g1_to_affine(a, p) == 1 {
        return ep_zero(addr, 128);
    }
    ep_fp_out(addr, a);
    ep_fp_out(addr + 64, a + 1);
    return 0;
}

// 256-byte G2 point at addr into projective d (6 slots).
@slots(fe, d)
@span(addr, 256) @pre(d < BFP_NS6)
fn ep_g2_in(d: u64, addr: u64) -> u64 {
    let a = E_T + 5;
    let i = 0;
    while i < 4 fuel 4 {
        if ep_fp_in(a + i, addr + 64 * i) == 0 {
            ep_err = 2;
            return 0;
        }
        i = i + 1;
    }
    if ct_fp2_eq(a, S_ZERO2) == 1 && ct_fp2_eq(a + 2, S_ZERO2) == 1 {
        ct_g2_set_inf(d);
        return 1;
    }
    if g2_on_curve(a) == 0 {
        ep_err = 3;
        return 0;
    }
    ct_g2_from_affine(d, a);
    return 1;
}

@slots(fe, p)
@span(addr, 256) @pre(p < BFP_NS6)
fn ep_g2_out(addr: u64, p: u64) -> u64 {
    let a = E_T + 9;
    if ct_g2_to_affine(a, p) == 1 {
        return ep_zero(addr, 256);
    }
    let i = 0;
    while i < 4 fuel 4 {
        ep_fp_out(addr + 64 * i, a + i);
        i = i + 1;
    }
    return 0;
}

@span(inp, n, out, 128)
fn ep_g1add(inp: u64, n: u64, out: u64) -> u64 {
    if n != 256 {
        ep_err = 1;
        return 0;
    }
    if ep_g1_in(E_A, inp) == 0 || ep_g1_in(E_PT, inp + 128) == 0 {
        return 0;
    }
    ct_g1_add(E_A, E_A, E_PT);
    ep_g1_out(out, E_A);
    return 128;
}

@span(inp, n, out, 256)
fn ep_g2add(inp: u64, n: u64, out: u64) -> u64 {
    if n != 512 {
        ep_err = 1;
        return 0;
    }
    if ep_g2_in(E_A, inp) == 0 || ep_g2_in(E_PT, inp + 256) == 0 {
        return 0;
    }
    ct_g2_add(E_A, E_A, E_PT);
    ep_g2_out(out, E_A);
    return 256;
}

// E_TMP = k p for the public 32-byte big-endian scalar at s; p projective
// G1 at E_PT. 4-bit fixed window over E_WIN + 3 j = j p.
@span(s, 32)
fn ep_g1_mul(s: u64) -> u64 {
    ct_g1_set_inf(E_WIN);
    ct_g1_copy(E_WIN + 3, E_PT);
    let j = 2;
    while j < 16 fuel 14 {
        ct_g1_add(E_WIN + 3 * j, E_WIN + 3 * (j - 1), E_PT);
        j = j + 1;
    }
    let acc = E_TMP;
    ct_g1_set_inf(acc);
    let started = 0;
    let i = 0;
    while i < 64 fuel 64 {
        let b = load8(s + i / 2);
        let w = b & 15;
        if (i & 1) == 0 {
            w = b >> 4;
        }
        if started == 1 {
            ct_g1_dbl(acc, acc);
            ct_g1_dbl(acc, acc);
            ct_g1_dbl(acc, acc);
            ct_g1_dbl(acc, acc);
        }
        if w != 0 {
            ct_g1_add(acc, acc, E_WIN + 3 * w);
            started = 1;
        }
        i = i + 1;
    }
    return 0;
}

@span(s, 32)
fn ep_g2_mul(s: u64) -> u64 {
    ct_g2_set_inf(E_WIN);
    ct_g2_copy(E_WIN + 6, E_PT);
    let j = 2;
    while j < 16 fuel 14 {
        ct_g2_add(E_WIN + 6 * j, E_WIN + 6 * (j - 1), E_PT);
        j = j + 1;
    }
    let acc = E_TMP;
    ct_g2_set_inf(acc);
    let started = 0;
    let i = 0;
    while i < 64 fuel 64 {
        let b = load8(s + i / 2);
        let w = b & 15;
        if (i & 1) == 0 {
            w = b >> 4;
        }
        if started == 1 {
            ct_g2_dbl(acc, acc);
            ct_g2_dbl(acc, acc);
            ct_g2_dbl(acc, acc);
            ct_g2_dbl(acc, acc);
        }
        if w != 0 {
            ct_g2_add(acc, acc, E_WIN + 6 * w);
            started = 1;
        }
        i = i + 1;
    }
    return 0;
}

// ---- MSM (vartime; inputs are public). Each scalar is reduced mod r
// (points are subgroup-checked first), then split with an endomorphism:
//   G1: k = k0 + k1 x^2 (base-x^2 digits, each < 2^128), x^2 P = -sigma(P)
//       = (beta x, -y);
//   G2: k = d0 + d1 |x| + d2 |x|^2 + d3 |x|^3 (base-|x| digits, each
//       < 2^64), |x| Q = -psi(Q), so the points are Q, -psi(Q), psi^2(Q),
//       -psi^3(Q).
// Digits are valid because r = x^4 - x^2 + 1 > k; the divisions are
// Barrett's (em_bdiv). Below EM_PK1 (G1) / EM_PK2 (G2) pairs every (point,
// digit) term gets a width-4 wNAF and a table of P, 3P, 5P, 7P, and the
// terms of a batch share one doubling chain (Straus); batches hold EM_G1T /
// EM_G2T terms and are summed into EM_TOT. From there on the terms go to
// Pippenger's buckets (em_pip, below), which also end in EM_TOT.
// Slots: EM_TAB 3900..6203 (Straus tables, 12 slots per G1 term, 24 per G2
// term; Pippenger's buckets), EM_2P..EM_PP+5 = 6210..6245 temps, and
// 13312..14751 Pippenger's points, products and temps (all owned by this
// file).
// Multiprecision scratch em_w (32-bit limbs, little-endian): K at 0
// (9 limbs), Q at 10, RM at 20, DG at 30, the reciprocals 2^256 / x^2 at
// 40 and 2^256 / |x| at 48 (8 limbs each), Barrett temps at 56, 66 and 76
// (9 limbs) and 120 (17 limbs), r at 90, x^2 at 100, |x| at 110.

@slots(fe, 2304) const EM_TAB = 3900;
@slots(fe, 6) const EM_2P = 6210;
@slots(fe, 6) const EM_NEG = 6216;
@slots(fe, 6) const EM_ACC = 6222;
@slots(fe, 6) const EM_TOT = 6228;
@slots(fe, 6) const EM_PSI = 6234;
@slots(fe, 6) const EM_PP = 6240;
const EM_G1T = 192;
const EM_G2T = 96;
const EM_NS = 130;
const EM_K = 0;
const EM_Q = 10;
const EM_RM = 20;
const EM_DG = 30;
const EM_MU1 = 40;
const EM_MUX = 48;
const EM_T1 = 56;
const EM_R9 = 66;
const EM_D9 = 76;
const EM_R = 90;
const EM_X2 = 100;
const EM_X = 110;
const EM_PR = 120;
const EM_M32 = 4294967295;

// 32-bit limbs
@range(EM_M32) var em_w: [u64; 144];
var em_naf: [u64; 24960];
// at most EM_G1T Straus terms (em_g1_terms / em_g2_terms flush first)
@range(EM_G1T) var em_nt: u64;
@range(EM_NS - 1) var em_top: u64;
var em_ready: u64;

fn em_setup() -> u64 {
    if em_ready == 1 {
        return 0;
    }
    em_w[EM_R] = 1;
    em_w[EM_R + 1] = 4294967295;
    em_w[EM_R + 2] = 4294859774;
    em_w[EM_R + 3] = 1404937218;
    em_w[EM_R + 4] = 161601541;
    em_w[EM_R + 5] = 859428872;
    em_w[EM_R + 6] = 698187080;
    em_w[EM_R + 7] = 1944954707;
    em_w[EM_R + 8] = 0;
    em_w[EM_X2] = 0;
    em_w[EM_X2 + 1] = 1;
    em_w[EM_X2 + 2] = 107522;
    em_w[EM_X2 + 3] = 2890245121;
    em_w[EM_X2 + 4] = 0;
    em_w[EM_X] = 65536;
    em_w[EM_X + 1] = 3523280896;
    em_w[EM_X + 2] = 0;
    em_w[EM_X + 3] = 0;
    em_w[EM_X + 4] = 0;
    em_mu(EM_MU1, EM_X2);
    em_mu(EM_MUX, EM_X);
    em_ready = 1;
    return 0;
}

// 1 if em_w[a..a+n] >= em_w[b..b+n].
fn em_ge(a: u64, b: u64, n: u64) -> u64 {
    let i = n;
    while i > 0 fuel 16 {
        i = i - 1;
        let x = em_w[a + i];
        let y = em_w[b + i];
        if x != y {
            if x > y {
                return 1;
            }
            return 0;
        }
    }
    return 1;
}

// em_w[a..a+n] -= em_w[b..b+n] (no underflow by the caller).
fn em_sub(a: u64, b: u64, n: u64) -> u64 {
    let br = 0;
    let i = 0;
    while i < n fuel 16 {
        let t = em_w[a + i] + 4294967296 - em_w[b + i] - br;
        em_w[a + i] = t & EM_M32;
        br = 1 - (t >> 32);
        i = i + 1;
    }
    return 0;
}

fn em_is_zero(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 16 {
        if em_w[a + i] != 0 {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

fn em_cp(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 16 {
        em_w[d + i] = em_w[s + i];
        i = i + 1;
    }
    return 0;
}

// K = the 32-byte big-endian scalar at s, mod r.
@span(s, 32)
fn em_load(s: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let b = s + 28 - 4 * i;
        em_w[EM_K + i] = (load8(b) << 24) | (load8(b + 1) << 16) | (load8(b + 2) << 8) | load8(b + 3);
        i = i + 1;
    }
    em_w[EM_K + 8] = 0;
    // K < 2^256 < 3 r: c < 3 never stops the loop early
    let c = 0;
    while c < 3 && em_ge(EM_K, EM_R, 9) == 1 fuel 3 {
        em_sub(EM_K, EM_R, 9);
        c = c + 1;
    }
    return 0;
}

// Q = K / den, RM = K mod den, den 5 limbs (< 2^129); binary long division
// (em_setup's reciprocals; the scalars use em_bdiv).
fn em_divmod(den: u64) -> u64 {
    let i = 0;
    while i < 9 fuel 9 {
        em_w[EM_Q + i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 5 fuel 5 {
        em_w[EM_RM + i] = 0;
        i = i + 1;
    }
    let top = 9;
    while top > 0 fuel 9 {
        if em_w[EM_K + top - 1] != 0 {
            break;
        }
        top = top - 1;
    }
    let b = top * 32;
    while b > 0 fuel 288 {
        b = b - 1;
        let c = (em_w[EM_K + b / 32] >> (b % 32)) & 1;
        let j = 0;
        while j < 5 fuel 5 {
            let t = (em_w[EM_RM + j] << 1) | c;
            c = t >> 32;
            em_w[EM_RM + j] = t & EM_M32;
            j = j + 1;
        }
        if em_ge(EM_RM, den, 5) == 1 {
            em_sub(EM_RM, den, 5);
            em_w[EM_Q + b / 32] = em_w[EM_Q + b / 32] | (1 << (b % 32));
        }
    }
    return 0;
}

// em_w[d..d+8] = floor(2^256 / den) (em_divmod; once, in em_setup).
fn em_mu(d: u64, den: u64) -> u64 {
    let i = 0;
    while i < 9 fuel 9 {
        em_w[EM_K + i] = 0;
        i = i + 1;
    }
    em_w[EM_K + 8] = 1;
    em_divmod(den);
    em_cp(d, EM_Q, 8);
    return 0;
}

// em_w[d..d+na+nb] = em_w[a..a+na] em_w[b..b+nb].
@pre(d < 128 && a < 136 && na <= 9 && b < 137 && nb <= 8)
fn em_mul(d: u64, a: u64, na: u64, b: u64, nb: u64) -> u64 {
    let i = 0;
    let n = na + nb;
    while i < n fuel 32 {
        em_w[d + i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < na fuel 16 {
        let x = em_w[a + i];
        if x != 0 {
            let c = 0;
            let j = 0;
            while j < nb fuel 16 {
                let t = x * em_w[b + j] + em_w[d + i + j] + c;
                em_w[d + i + j] = t & EM_M32;
                c = t >> 32;
                j = j + 1;
            }
            em_w[d + i + nb] = c;
        }
        i = i + 1;
    }
    return 0;
}

// em_w[d..d+n] = em_w[s..s+m] >> sh bits.
fn em_shr(d: u64, s: u64, m: u64, sh: u64, n: u64) -> u64 {
    let q = sh / 32;
    let r = sh % 32;
    let i = 0;
    while i < n fuel 16 {
        let v = 0;
        if i + q < m {
            v = em_w[s + i + q] >> r;
            if r != 0 && i + q + 1 < m {
                v = v | ((em_w[s + i + q + 1] << (32 - r)) & EM_M32);
            }
        }
        em_w[d + i] = v;
        i = i + 1;
    }
    return 0;
}

fn em_inc(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 16 {
        let t = em_w[a + i] + 1;
        em_w[a + i] = t & EM_M32;
        if t <= EM_M32 {
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

// Q = K / den, RM = K mod den for K < 2^256 at EM_K, den dn limbs with its
// top bit at nbits - 1, mu = floor(2^256 / den): Barrett's estimate
// ((K >> (nbits - 1)) mu) >> (257 - nbits) is at most 2 below K / den.
fn em_bdiv(den: u64, dn: u64, mu: u64, nbits: u64) -> u64 {
    em_shr(EM_T1, EM_K, 9, nbits - 1, 9);
    em_mul(EM_PR, EM_T1, 9, mu, 8);
    em_shr(EM_Q, EM_PR, 17, 257 - nbits, 9);
    em_mul(EM_PR, EM_Q, 9, den, dn);
    em_cp(EM_R9, EM_K, 9);
    em_sub(EM_R9, EM_PR, 9);
    let i = 0;
    while i < 9 fuel 9 {
        em_w[EM_D9 + i] = 0;
        if i < dn {
            em_w[EM_D9 + i] = em_w[den + i];
        }
        i = i + 1;
    }
    // the estimate is at most 2 below: c < 3 never stops the loop early
    let c = 0;
    while c < 3 && em_ge(EM_R9, EM_D9, 9) == 1 fuel 3 {
        em_sub(EM_R9, EM_D9, 9);
        em_inc(EM_Q, 9);
        c = c + 1;
    }
    em_cp(EM_RM, EM_R9, 5);
    return 0;
}

// Width-4 wNAF of em_w[src..src+5] (consumed) into em_naf at term t:
// entry 0, or 2 m + s for the digit (-1)^s m, m in 1, 3, 5, 7. Returns 0
// for a zero digit (no term).
@pre(src < 136 && t < EM_G1T)
fn em_naf_term(src: u64, t: u64) -> u64 {
    if em_is_zero(src, 5) == 1 {
        return 0;
    }
    let base = t * EM_NS;
    let i = 0;
    while i < EM_NS fuel 130 {
        em_naf[base + i] = 0;
        i = i + 1;
    }
    i = 0;
    // a digit below 2^129 has at most EM_NS = 130 wNAF positions
    while i < EM_NS && em_is_zero(src, 5) == 0 fuel 130 {
        let lo = em_w[src];
        if (lo & 1) == 1 {
            let m = lo & 15;
            if m < 8 {
                em_naf[base + i] = 2 * m;
                // lo - m with m = lo & 15, for lo < 2^32
                em_w[src] = lo & 4294967280;
            } else {
                em_naf[base + i] = 2 * (16 - m) + 1;
                let c = 16 - m;
                let j = 0;
                while j < 5 fuel 5 {
                    let s = em_w[src + j] + c;
                    em_w[src + j] = s & EM_M32;
                    c = s >> 32;
                    j = j + 1;
                }
            }
        }
        let j = 0;
        while j < 5 fuel 5 {
            let v = em_w[src + j] >> 1;
            if j < 4 {
                v = v | ((em_w[src + j + 1] & 1) << 31);
            }
            em_w[src + j] = v;
            j = j + 1;
        }
        i = i + 1;
    }
    // i >= 1 (src was not zero): i > em_top + 1 is i - 1 > em_top
    if i > em_top + 1 {
        em_top = i - 1;
    }
    return 1;
}

// Table P, 3P, 5P, 7P of term t from projective p.
@slots(fe, p)
@pre(t < EM_G1T && p < BFP_NS3)
fn em_g1_table(t: u64, p: u64) -> u64 {
    let b = EM_TAB + 12 * t;
    ct_g1_copy(b, p);
    ct_g1_dbl(EM_2P, p);
    ct_g1_add(b + 3, b, EM_2P);
    ct_g1_add(b + 6, b + 3, EM_2P);
    ct_g1_add(b + 9, b + 6, EM_2P);
    return 0;
}

@slots(fe, p)
@pre(t < EM_G2T && p < BFP_NS6)
fn em_g2_table(t: u64, p: u64) -> u64 {
    let b = EM_TAB + 24 * t;
    ct_g2_copy(b, p);
    ct_g2_dbl(EM_2P, p);
    ct_g2_add(b + 6, b, EM_2P);
    ct_g2_add(b + 12, b + 6, EM_2P);
    ct_g2_add(b + 18, b + 12, EM_2P);
    return 0;
}

// EM_TOT += sum of the batch's terms (one shared doubling chain).
@trusted("q is a Straus table entry or its negation at EM_NEG, chosen per digit")
priv fn em_g1_flush() -> u64 {
    if em_nt == 0 {
        return 0;
    }
    let started = 0;
    let i = em_top + 1;
    while i > 0 fuel 131 {
        i = i - 1;
        if started == 1 {
            ct_g1_dbl(EM_ACC, EM_ACC);
        }
        let t = 0;
        while t < em_nt fuel 192 {
            let e = em_naf[t * EM_NS + i];
            if e != 0 {
                let q = EM_TAB + 12 * t + 3 * (e >> 2);
                if (e & 1) == 1 {
                    ct_g1_neg(EM_NEG, q);
                    q = EM_NEG;
                }
                if started == 0 {
                    ct_g1_copy(EM_ACC, q);
                    started = 1;
                } else {
                    ct_g1_add(EM_ACC, EM_ACC, q);
                }
            }
            t = t + 1;
        }
    }
    if started == 1 {
        ct_g1_add(EM_TOT, EM_TOT, EM_ACC);
    }
    em_nt = 0;
    em_top = 0;
    return 0;
}

@trusted("q is a Straus table entry or its negation at EM_NEG, chosen per digit")
priv fn em_g2_flush() -> u64 {
    if em_nt == 0 {
        return 0;
    }
    let started = 0;
    let i = em_top + 1;
    while i > 0 fuel 131 {
        i = i - 1;
        if started == 1 {
            ct_g2_dbl(EM_ACC, EM_ACC);
        }
        let t = 0;
        while t < em_nt fuel EM_G1T {    // em_nt <= EM_G2T here (the flush above), EM_G1T its declared bound (tl0c 119)
            let e = em_naf[t * EM_NS + i];
            if e != 0 {
                let q = EM_TAB + 24 * t + 6 * (e >> 2);
                if (e & 1) == 1 {
                    ct_g2_neg(EM_NEG, q);
                    q = EM_NEG;
                }
                if started == 0 {
                    ct_g2_copy(EM_ACC, q);
                    started = 1;
                } else {
                    ct_g2_add(EM_ACC, EM_ACC, q);
                }
            }
            t = t + 1;
        }
    }
    if started == 1 {
        ct_g2_add(EM_TOT, EM_TOT, EM_ACC);
    }
    em_nt = 0;
    em_top = 0;
    return 0;
}

// Terms for the subgroup-checked projective G1 point at E_PT (Z = 1) and
// the scalar at s.
@span(s, 32)
fn em_g1_terms(s: u64) -> u64 {
    em_load(s);
    if em_is_zero(EM_K, 9) == 1 {
        return 0;
    }
    if em_nt + 2 > EM_G1T {
        em_g1_flush();
    }
    em_bdiv(EM_X2, 4, EM_MU1, 128);
    em_cp(EM_DG, EM_RM, 5);
    // em_nt <= EM_G1T - 2 after the flush: the t < EM_G1T tests never fail
    let t = em_nt;
    if t < EM_G1T && em_naf_term(EM_DG, t) == 1 {
        em_g1_table(t, E_PT);
        em_nt = t + 1;
    }
    em_cp(EM_DG, EM_Q, 5);
    t = em_nt;
    if t < EM_G1T && em_naf_term(EM_DG, t) == 1 {
        ct_fp_mul(EM_PP, E_PT, H2G_K + H2K_BETA);
        ct_fp_neg(EM_PP + 1, E_PT + 1);
        ct_fp_copy(EM_PP + 2, E_PT + 2);
        em_g1_table(t, EM_PP);
        em_nt = t + 1;
    }
    return 0;
}

@span(s, 32)
fn em_g2_terms(s: u64) -> u64 {
    em_load(s);
    if em_is_zero(EM_K, 9) == 1 {
        return 0;
    }
    if em_nt + 4 > EM_G2T {
        em_g2_flush();
    }
    ct_g2_copy(EM_PSI, E_PT);
    let j = 0;
    while j < 4 fuel 4 {
        if j < 3 {
            em_bdiv(EM_X, 2, EM_MUX, 64);
            em_cp(EM_DG, EM_RM, 5);
            em_cp(EM_K, EM_Q, 9);
        } else {
            em_cp(EM_DG, EM_K, 5);
        }
        if j > 0 {
            g2_psi(EM_PSI, EM_PSI);
        }
        // em_nt <= EM_G2T - 4 after the flush: t < EM_G2T never fails
        let t = em_nt;
        if t < EM_G2T && em_naf_term(EM_DG, t) == 1 {
            if (j & 1) == 1 {
                ct_g2_neg(EM_PP, EM_PSI);
                em_g2_table(t, EM_PP);
            } else {
                em_g2_table(t, EM_PSI);
            }
            em_nt = t + 1;
        }
        j = j + 1;
    }
    return 0;
}

// ---- Pippenger. Each term's digit is cut into signed c-bit windows
// (em_c from the term count), and the term's point, negated for a negative
// window digit, goes to bucket (window, |digit|): H = 2^(c-1) buckets per
// window. Points are read EM_C1 (G1) / EM_C2 (G2) at a time and their
// additions queued per bucket (em_bhead lists over em_naf); the buckets
// are then filled in rounds, one addition per bucket per round, in affine
// coordinates, a round's additions sharing one inversion (Montgomery's
// trick, the products at em_abase). An empty bucket takes the point as is,
// a bucket equal to the point doubles, and its negative empties the
// bucket. When fewer than em_nmin buckets still have additions queued the
// rest go in projective coordinates (complete formulas, no inversion) and
// those buckets stay projective (state 2; 1 is affine, 0 empty). At the
// end each window is sum_j j B_j, as the running sums of B_H + ... + B_j,
// and the windows are combined with c doublings each (Horner).
// Slots: buckets from EM_BK (3 g slots each, x y z; at most 704 G1 or 352
// G2 buckets: 3900..6011), the points read at EM_PT1 (x, beta x, y per G1
// point: 13312..13695) or EM_PT2 (affine Q, psi(Q), psi^2(Q), psi^3(Q) per
// G2 point: 13312..14335), the products at EM_A1 (13696..14207) or EM_A2
// (14336..14719), temps EM_TP 14720..14751. An addition (em_naf entry) is
// x slot | y slot << 16 | bucket << 32 | negate << 62; its list link is at
// em_naf[EM_NX + index].

@slots(fe, 2112, EM_TAB) const EM_BK = 3900;
// em_pip's range 13312..14751 (the G1 and G2 layouts below share it).
@slots(fe, 1440) const EM_PIP = 13312;
@slots(fe, 384, EM_PIP) const EM_PT1 = 13312;
@slots(fe, 1024, EM_PIP) const EM_PT2 = 13312;
@slots(fe, 512, EM_PIP) const EM_A1 = 13696;
@slots(fe, 384, EM_PIP) const EM_A2 = 14336;
@slots(fe, 32, EM_PIP) const EM_TP = 14720;
const EM_C1 = 128;
const EM_C2 = 64;
const EM_B1 = 512;
const EM_B2 = 192;
const EM_NX = 12480;
const EM_PK1 = 16;
const EM_PK2 = 8;
const EM_NMIN1 = 16;
const EM_NMIN2 = 8;

// em_win's 3..6 bits, 2^(em_c - 1) buckets, (bits + em_c) / em_c windows
// (at most 43; 44 is the bound from em_c >= 3 alone)
@range(6) var em_c: u64;
@range(32) var em_h: u64;
@range(44) var em_nw: u64;
var em_nq: u64;
var em_na: u64;
var em_nmin: u64;
var em_bmax: u64;
var em_abase: u64;
var em_bst: [u64; 704];
var em_bhead: [u64; 704];
@range(703) var em_act: [u64; 704];
var em_bop: [u64; 512];
var em_bkd: [u64; 512];

// Fp (g = 1) or Fp2 (g = 2) and G1 / G2 projective helpers.
@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn em_fcopy(d: u64, a: u64, g: u64) -> u64 {
    ct_fp_copy(d, a);
    if g == 2 {
        ct_fp_copy(d + 1, a + 1);
    }
    return 0;
}

@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn em_fneg(d: u64, a: u64, g: u64) -> u64 {
    ct_fp_neg(d, a);
    if g == 2 {
        ct_fp_neg(d + 1, a + 1);
    }
    return 0;
}

@slots(fe, d, a, b)
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn em_fadd(d: u64, a: u64, b: u64, g: u64) -> u64 {
    ct_fp_add(d, a, b);
    if g == 2 {
        ct_fp_add(d + 1, a + 1, b + 1);
    }
    return 0;
}

@slots(fe, d, a, b)
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn em_fsub(d: u64, a: u64, b: u64, g: u64) -> u64 {
    ct_fp_sub(d, a, b);
    if g == 2 {
        ct_fp_sub(d + 1, a + 1, b + 1);
    }
    return 0;
}

@slots(fe, a, b)
@pre(a < BFP_NS2 && b < BFP_NS2)
fn em_feq(a: u64, b: u64, g: u64) -> u64 {
    if g == 1 {
        return ct_fp_eq(a, b);
    }
    return ct_fp2_eq(a, b);
}

// d may alias a, not b.
@slots(fe, d, a, b)
@pre(d < BFP_NS2 && a < BFP_NS2 && b < BFP_NS2)
fn em_fmul(d: u64, a: u64, b: u64, g: u64) -> u64 {
    if g == 1 {
        ct_fp_mul(d, a, b);
    } else {
        ct_fp2_mul(d, a, b);
    }
    return 0;
}

@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn em_fsqr(d: u64, a: u64, g: u64) -> u64 {
    if g == 1 {
        ct_fp_sqr(d, a);
    } else {
        ct_fp2_sqr(d, a);
    }
    return 0;
}

@slots(fe, d, a)
@pre(d < BFP_NS2 && a < BFP_NS2)
fn em_finv(d: u64, a: u64, g: u64) -> u64 {
    if g == 1 {
        ct_fp_inv(d, a);
    } else {
        ct_fp2_inv(d, a);
    }
    return 0;
}

@slots(fe, d, p, q)
@pre(d < BFP_NS6 && p < BFP_NS6 && q < BFP_NS6)
fn em_padd(d: u64, p: u64, q: u64, g: u64) -> u64 {
    if g == 1 {
        ct_g1_add(d, p, q);
    } else {
        ct_g2_add(d, p, q);
    }
    return 0;
}

@slots(fe, d, p)
@pre(d < BFP_NS6 && p < BFP_NS6)
fn em_pcopy(d: u64, p: u64, g: u64) -> u64 {
    if g == 1 {
        ct_g1_copy(d, p);
    } else {
        ct_g2_copy(d, p);
    }
    return 0;
}

// Affine psi on G2: d = psi(s) (4 slots each).
@slots(fe, d, s)
@pre(d < BFP_NS4 && s < BFP_NS4)
fn em_psi(d: u64, s: u64) -> u64 {
    ct_fp2_conj(d, s);
    ct_fp2_mul(d, d, H2G_K + H2K_PSIX);
    ct_fp2_conj(d + 2, s + 2);
    ct_fp2_mul(d + 2, d + 2, H2G_K + H2K_PSIY);
    return 0;
}

// Window bits for nt terms (measured on tests/crypto/bls/bench.sh).
@total fn em_win(nt: u64, g: u64) -> u64 {
    let t3 = 16;
    let t4 = 64;
    let t5 = 320;
    if g == 2 {
        t3 = 24;
        t4 = 48;
        t5 = 96;
    }
    if nt < t3 {
        return 3;
    }
    if nt < t4 {
        return 4;
    }
    if nt < t5 {
        return 5;
    }
    return 6;
}

// Queues the additions of the term with digit em_w[src..src+5] and point
// (xs, ys), negated when s is 1.
fn em_push(src: u64, xs: u64, ys: u64, s: u64) -> u64 {
    let full = 1 << em_c;
    let mask = full - 1;
    let carry = 0;
    let w = 0;
    while w < em_nw fuel 64 {
        let bit = w * em_c;
        let li = bit / 32;
        let sh = bit % 32;
        let v = em_w[src + li] >> sh;
        if sh + em_c > 32 && li + 1 < 5 {
            v = v | (em_w[src + li + 1] << (32 - sh));
        }
        v = (v & mask) + carry;
        let neg = 0;
        carry = 0;
        if v > em_h {
            // em_h < v <= mask + 1 = full <= 64: full - v < 64, so the
            // mask keeps it
            v = wsub(full, v) & 63;
            neg = 1;
            carry = 1;
        }
        if v > 0 {
            // v >= 1
            let b = wsub(w * em_h + v, 1);
            let q = em_nq;
            let na = em_na;
            // b < em_nw em_h <= 704, and em_pip's cap keeps q < EM_NX and
            // na < 704: the test never fails
            if b < 704 && q < EM_NX && na < 704 {
                em_naf[q] = xs | (ys << 16) | (b << 32) | ((s ^ neg) << 62);
                em_naf[EM_NX + q] = em_bhead[b];
                if em_bhead[b] == 0 {
                    em_act[na] = b;
                    em_na = na + 1;
                }
                em_bhead[b] = q + 1;
                em_nq = q + 1;
            }
        }
        w = w + 1;
    }
    return 0;
}

// Projective bucket bx += the point (xs, ys), negated when s is 1.
@slots(fe, bx, xs, ys)
@pre(bx < BFP_NS6 && xs < BFP_NS2 && ys < BFP_NS2 && g <= 2)
fn em_pmix(bx: u64, xs: u64, ys: u64, s: u64, g: u64) -> u64 {
    let p = EM_TP + 10;
    em_fcopy(p, xs, g);
    if s == 1 {
        em_fneg(p + g, ys, g);
    } else {
        em_fcopy(p + g, ys, g);
    }
    if g == 1 {
        ct_fp_copy(p + 2, S_ONE);
    } else {
        ct_fp2_copy(p + 4, S_ONE2);
    }
    em_padd(bx, bx, p, g);
    return 0;
}

// Addition op into its bucket: done at once (0: empty or projective
// bucket, cancellation) or entered as batch entry n (1; em_bkd 1 for a
// doubling).
@trusted("point and bucket slots decoded from op, halted unless the bucket b < 704 with its 3g slots inside EM_BK's 2112 and xs, ys < BFP_NS2; em_bop holds only ops that passed")
priv fn em_take(op: u64, n: u64, g: u64) -> u64 {
    let b = (op >> 32) & 1073741823;
    let xs = op & 65535;
    let ys = (op >> 16) & 65535;
    let s = op >> 62;
    if b >= 704 || g > 2 || 3 * g * b + 3 * g > 2112 || xs >= BFP_NS2 || ys >= BFP_NS2 {
        rt_fatal(70);
    }
    let bx = EM_BK + 3 * g * b;
    let by = bx + g;
    let st = em_bst[b];
    if st == 2 {
        em_pmix(bx, xs, ys, s, g);
        return 0;
    }
    if st == 0 {
        em_fcopy(bx, xs, g);
        if s == 1 {
            em_fneg(by, ys, g);
        } else {
            em_fcopy(by, ys, g);
        }
        em_bst[b] = 1;
        return 0;
    }
    let kd = 0;
    if em_feq(bx, xs, g) == 1 {
        let yv = ys;
        if s == 1 {
            em_fneg(EM_TP + 4, ys, g);
            yv = EM_TP + 4;
        }
        if em_feq(by, yv, g) == 0 {
            em_bst[b] = 0;
            return 0;
        }
        kd = 1;
    }
    em_bop[n] = op;
    em_bkd[n] = kd;
    return 1;
}

// d = the denominator of batch entry i: x_P - x_B, or 2 y_B to double.
@trusted("point slot decoded from an em_bop op, which em_take bounds (bucket < 704 inside EM_BK, xs, ys < BFP_NS2) before storing it")
@slots(fe, d)
priv fn em_den(d: u64, i: u64, g: u64) -> u64 {
    let op = em_bop[i];
    let bx = EM_BK + 3 * g * ((op >> 32) & 1073741823);
    if em_bkd[i] == 1 {
        em_fadd(d, bx + g, bx + g, g);
    } else {
        em_fsub(d, op & 65535, bx, g);
    }
    return 0;
}

// Batch entry i with inv = 1 / its denominator: B = B + P (or 2 B).
@trusted("point slots decoded from em_bop ops, which em_take bounds (bucket < 704 inside EM_BK, xs, ys < BFP_NS2) before storing them")
@slots(fe, inv)
priv fn em_apply(i: u64, inv: u64, g: u64) -> u64 {
    let op = em_bop[i];
    let xs = op & 65535;
    let ys = (op >> 16) & 65535;
    let s = op >> 62;
    let bx = EM_BK + 3 * g * ((op >> 32) & 1073741823);
    let by = bx + g;
    let l = EM_TP;
    let x3 = EM_TP + 2;
    let t = EM_TP + 4;
    if em_bkd[i] == 0 {
        // l = (+-y_P - y_B) / (x_P - x_B), negated when s is 1
        if s == 1 {
            em_fadd(t, ys, by, g);
        } else {
            em_fsub(t, ys, by, g);
        }
        em_fmul(l, t, inv, g);
        em_fsqr(x3, l, g);
        em_fsub(x3, x3, bx, g);
        em_fsub(x3, x3, xs, g);
    } else {
        em_fsqr(t, bx, g);
        em_fadd(x3, t, t, g);
        em_fadd(t, x3, t, g);
        em_fmul(l, t, inv, g);
        em_fsqr(x3, l, g);
        em_fsub(x3, x3, bx, g);
        em_fsub(x3, x3, bx, g);
        s = 0;
    }
    if s == 1 {
        em_fsub(t, x3, bx, g);
    } else {
        em_fsub(t, bx, x3, g);
    }
    em_fcopy(bx, x3, g);
    em_fmul(t, t, l, g);
    em_fsub(by, t, by, g);
    return 0;
}

// The n batch entries with one inversion.
@trusted("products base em_abase is EM_A1 or EM_A2, set by em_pip at run time")
priv fn em_batch(n: u64, g: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let a = em_abase;
    let dt = EM_TP + 6;
    let ti = EM_TP + 8;
    em_den(a, 0, g);
    let i = 1;
    while i < n fuel 512 {
        em_den(dt, i, g);
        em_fmul(a + g * i, a + g * (i - 1), dt, g);
        i = i + 1;
    }
    em_finv(ti, a + g * (n - 1), g);
    i = n - 1;
    while i > 0 fuel 512 {
        em_den(dt, i, g);
        em_fmul(a + g * i, a + g * (i - 1), ti, g);
        em_fmul(ti, ti, dt, g);
        i = i - 1;
    }
    em_fcopy(a, ti, g);
    i = 0;
    while i < n fuel 512 {
        em_apply(i, a + g * i, g);
        i = i + 1;
    }
    return 0;
}

// The remaining queued additions, projective.
@pre(g >= 1 && g <= 2)
fn em_flush_proj(g: u64) -> u64 {
    let r = 0;
    // em_na <= 704 and every list link is at most EM_NX (em_push), and the
    // lists hold at most EM_NX additions: the r, hd and c tests never stop
    // the loops early
    while r < em_na && r < 704 fuel 704 {
        let b = em_act[r];
        let bx = EM_BK + 3 * g * b;
        let hd = em_bhead[b];
        let c = 0;
        while hd > 0 && hd <= EM_NX && c < EM_NX fuel 1000000 {
            let h = hd - 1;
            hd = em_naf[EM_NX + h];
            em_bhead[b] = hd;
            c = c + 1;
            let op = em_naf[h];
            if em_bst[b] == 1 {
                if g == 1 {
                    ct_fp_copy(bx + 2, S_ONE);
                } else {
                    ct_fp2_copy(bx + 4, S_ONE2);
                }
                em_bst[b] = 2;
            }
            em_take(op, 0, g);
        }
        r = r + 1;
    }
    em_na = 0;
    return 0;
}

// Every queued addition, in rounds.
@pre(g >= 1 && g <= 2)
fn em_drain(g: u64) -> u64 {
    // every round takes at least one of the at most EM_NX queued additions,
    // and (as in em_flush_proj) the rd, r, hd, c and w tests never fail
    let rd = 0;
    while em_na > 0 && rd < 1000000 fuel 1000000 {
        rd = rd + 1;
        if em_na < em_nmin {
            return em_flush_proj(g);
        }
        let n = 0;
        let w = 0;
        let r = 0;
        while r < em_na && r < 704 fuel 704 {
            let b = em_act[r];
            r = r + 1;
            if n < em_bmax {
                let hd = em_bhead[b];
                let c = 0;
                while hd > 0 && hd <= EM_NX && c < EM_NX fuel 1000000 {
                    let h = hd - 1;
                    hd = em_naf[EM_NX + h];
                    em_bhead[b] = hd;
                    c = c + 1;
                    if em_take(em_naf[h], n, g) == 1 {
                        n = n + 1;
                        break;
                    }
                }
            }
            if em_bhead[b] != 0 && w < 704 {
                em_act[w] = b;
                w = w + 1;
            }
        }
        em_na = w;
        em_batch(n, g);
    }
    return 0;
}

// EM_TOT = sum over windows w of 2^(c w) sum_j j B_(w, j).
@trusted("q is a bucket or its projective copy at EM_TP + 10, chosen per bucket state")
priv fn em_reduce(g: u64) -> u64 {
    let pz = EM_TP + 10;
    let rr = EM_TP + 16;
    let ss = EM_TP + 22;
    if g == 1 {
        ct_g1_set_inf(EM_TOT);
    } else {
        ct_g2_set_inf(EM_TOT);
    }
    let started = 0;
    let w = em_nw;
    while w > 0 fuel 64 {
        w = w - 1;
        if started == 1 {
            let d = 0;
            while d < em_c fuel 8 {
                if g == 1 {
                    ct_g1_dbl(EM_TOT, EM_TOT);
                } else {
                    ct_g2_dbl(EM_TOT, EM_TOT);
                }
                d = d + 1;
            }
        }
        let rs = 0;
        let sv = 0;
        let j = em_h;
        while j > 0 fuel 64 {
            j = j - 1;
            let b = w * em_h + j;
            let st = em_bst[b];
            if st != 0 {
                let q = EM_BK + 3 * g * b;
                if st == 1 {
                    if g == 1 {
                        ct_g1_from_affine(pz, q);
                    } else {
                        ct_g2_from_affine(pz, q);
                    }
                    q = pz;
                }
                if rs == 0 {
                    em_pcopy(rr, q, g);
                    rs = 1;
                } else {
                    em_padd(rr, rr, q, g);
                }
            }
            if rs == 1 {
                if sv == 0 {
                    em_pcopy(ss, rr, g);
                    sv = 1;
                } else {
                    em_padd(ss, ss, rr, g);
                }
            }
        }
        if sv == 1 {
            if started == 0 {
                em_pcopy(EM_TOT, ss, g);
                started = 1;
            } else {
                em_padd(EM_TOT, EM_TOT, ss, g);
            }
        }
    }
    return 0;
}

// EM_TOT = the MSM of the k pairs at inp (g 1: G1, 160 bytes each; 2: G2,
// 288) by buckets; 0 with ep_err set on a bad point (checked in order).
@span(inp, n) @pre(k <= 1000000 && g >= 1 && g <= 2)
fn em_pip(inp: u64, n: u64, k: u64, g: u64) -> u64 {
    let cap = EM_C1;
    let bits = 128;
    let nt = 2 * k;
    em_bmax = EM_B1;
    em_abase = EM_A1;
    em_nmin = EM_NMIN1;
    if g == 2 {
        cap = EM_C2;
        bits = 64;
        nt = 4 * k;
        em_bmax = EM_B2;
        em_abase = EM_A2;
        em_nmin = EM_NMIN2;
    }
    let c = em_win(nt, g);
    em_c = c;
    em_h = 1 << (c - 1);
    em_nw = (bits + c) / c;
    let nb = em_nw * em_h;
    let b = 0;
    // nb = em_nw em_h <= 704
    while b < nb && b < 704 fuel 704 {
        em_bst[b] = 0;
        em_bhead[b] = 0;
        b = b + 1;
    }
    em_na = 0;
    let i = 0;
    // each round reads at least one pair: it < 10^6 never stops it early
    let it = 0;
    while i < k && it < 1000000 fuel 1000000 {
        it = it + 1;
        em_nq = 0;
        let np = 0;
        while np < cap && i < k fuel 1000000 {
            // i < k = n / 160 or n / 288: the pair at off is inside n, so the
            // off tests never fail (a1 and a2 have their own names: the
            // checker's span facts are per name)
            let off = 160 * i;
            if g == 2 {
                off = 288 * i;
            }
            i = i + 1;
            if g == 1 {
                if off + 160 > n {
                    return 0;
                }
                let a1 = inp + off;
                if ep_g1_in(E_PT, a1) == 0 {
                    return 0;
                }
                if g1_is_inf(E_PT) == 0 {
                    if g1_in_g1(E_PT) == 0 {
                        ep_err = 4;
                        return 0;
                    }
                    em_load(a1 + 128);
                    if em_is_zero(EM_K, 9) == 0 {
                        let ps = EM_PT1 + 3 * np;
                        ct_fp_copy(ps, E_PT);
                        ct_fp_mul(ps + 1, E_PT, H2G_K + H2K_BETA);
                        ct_fp_copy(ps + 2, E_PT + 1);
                        em_bdiv(EM_X2, 4, EM_MU1, 128);
                        em_cp(EM_DG, EM_RM, 5);
                        em_push(EM_DG, ps, ps + 2, 0);
                        em_cp(EM_DG, EM_Q, 5);
                        em_push(EM_DG, ps + 1, ps + 2, 1);
                        np = np + 1;
                    }
                }
            } else {
                if off + 288 > n {
                    return 0;
                }
                let a2 = inp + off;
                if ep_g2_in(E_PT, a2) == 0 {
                    return 0;
                }
                if g2_is_inf(E_PT) == 0 {
                    if g2_in_g2(E_PT) == 0 {
                        ep_err = 4;
                        return 0;
                    }
                    em_load(a2 + 256);
                    if em_is_zero(EM_K, 9) == 0 {
                        let ps = EM_PT2 + 16 * np;
                        ct_fp2_copy(ps, E_PT);
                        ct_fp2_copy(ps + 2, E_PT + 2);
                        let j = 0;
                        while j < 4 fuel 4 {
                            let pj = ps + 4 * j;
                            if j > 0 {
                                em_psi(pj, ps + 4 * j - 4);
                            }
                            if j < 3 {
                                em_bdiv(EM_X, 2, EM_MUX, 64);
                                em_cp(EM_DG, EM_RM, 5);
                                em_cp(EM_K, EM_Q, 9);
                            } else {
                                em_cp(EM_DG, EM_K, 5);
                            }
                            em_push(EM_DG, pj, pj + 2, j & 1);
                            j = j + 1;
                        }
                        np = np + 1;
                    }
                }
            }
        }
        em_drain(g);
    }
    em_reduce(g);
    return 1;
}

@span(inp, n, out, 128) @pre(n <= 160000000)
fn ep_g1msm(inp: u64, n: u64, out: u64) -> u64 {
    if n == 0 || n % 160 != 0 {
        ep_err = 1;
        return 0;
    }
    em_setup();
    let k = n / 160;
    if k >= EM_PK1 {
        if em_pip(inp, n, k, 1) == 0 {
            return 0;
        }
        ep_g1_out(out, EM_TOT);
        return 128;
    }
    ct_g1_set_inf(EM_TOT);
    em_nt = 0;
    em_top = 0;
    let i = 0;
    while i < k fuel 1000000 {
        // i < k = n / 160: the off test never fails
        let off = 160 * i;
        if off + 160 > n {
            return 0;
        }
        let a = inp + off;
        if ep_g1_in(E_PT, a) == 0 {
            return 0;
        }
        if g1_is_inf(E_PT) == 0 {
            if g1_in_g1(E_PT) == 0 {
                ep_err = 4;
                return 0;
            }
            em_g1_terms(a + 128);
        }
        i = i + 1;
    }
    em_g1_flush();
    ep_g1_out(out, EM_TOT);
    return 128;
}

@span(inp, n, out, 256) @pre(n <= 288000000)
fn ep_g2msm(inp: u64, n: u64, out: u64) -> u64 {
    if n == 0 || n % 288 != 0 {
        ep_err = 1;
        return 0;
    }
    em_setup();
    let k = n / 288;
    if k >= EM_PK2 {
        if em_pip(inp, n, k, 2) == 0 {
            return 0;
        }
        ep_g2_out(out, EM_TOT);
        return 256;
    }
    ct_g2_set_inf(EM_TOT);
    em_nt = 0;
    em_top = 0;
    let i = 0;
    while i < k fuel 1000000 {
        // i < k = n / 288: the off test never fails
        let off = 288 * i;
        if off + 288 > n {
            return 0;
        }
        let a = inp + off;
        if ep_g2_in(E_PT, a) == 0 {
            return 0;
        }
        if g2_is_inf(E_PT) == 0 {
            if g2_in_g2(E_PT) == 0 {
                ep_err = 4;
                return 0;
            }
            em_g2_terms(a + 256);
        }
        i = i + 1;
    }
    em_g2_flush();
    ep_g2_out(out, EM_TOT);
    return 256;
}


// Pairs are checked and collected 4 at a time into PAIR_P / PAIR_Q (the
// Miller loop's capacity); f accumulates the Miller values, then one final
// exponentiation. Pairs with an infinity point contribute 1.
@span(inp, n, out, 32) @pre(n <= 384000000)
fn ep_pairing(inp: u64, n: u64, out: u64) -> u64 {
    if n == 0 || n % 384 != 0 {
        ep_err = 1;
        return 0;
    }
    let k = n / 384;
    ct_fp12_one(E_F);
    let cnt = 0;
    let i = 0;
    while i < k fuel 1000000 {
        // i < k = n / 384: the off test never fails
        let off = 384 * i;
        if off + 384 > n {
            return 0;
        }
        let a = inp + off;
        if ep_g1_in(E_A, a) == 0 {
            return 0;
        }
        let pinf = g1_is_inf(E_A);
        if pinf == 0 && g1_in_g1(E_A) == 0 {
            ep_err = 4;
            return 0;
        }
        ct_fp_copy(PAIR_P + 2 * cnt, E_T + 1);
        ct_fp_copy(PAIR_P + 2 * cnt + 1, E_T + 2);
        if ep_g2_in(E_PT, a + 128) == 0 {
            return 0;
        }
        let qinf = g2_is_inf(E_PT);
        if qinf == 0 && g2_in_g2(E_PT) == 0 {
            ep_err = 4;
            return 0;
        }
        if pinf == 0 && qinf == 0 {
            ct_fp2_copy(PAIR_Q + 4 * cnt, E_T + 5);
            ct_fp2_copy(PAIR_Q + 4 * cnt + 2, E_T + 7);
            cnt = cnt + 1;
            // cnt <= 4: >= is ==
            if cnt >= 4 {
                miller_multi(E_F2, 4);
                ct_fp12_mul(E_F, E_F, E_F2);
                cnt = 0;
            }
        }
        i = i + 1;
    }
    if cnt > 0 {
        miller_multi(E_F2, cnt);
        ct_fp12_mul(E_F, E_F, E_F2);
    }
    final_exp(E_F, E_F);
    ep_zero(out, 32);
    store8(out + 31, ct_fp12_eq(E_F, S_FP12ONE));
    return 32;
}

@span(inp, n, out, 128)
fn ep_map_g1(inp: u64, n: u64, out: u64) -> u64 {
    if n != 64 {
        ep_err = 1;
        return 0;
    }
    if ep_fp_in(E_T + 20, inp) == 0 {
        ep_err = 2;
        return 0;
    }
    map_to_curve_g1_proj(E_A, E_T + 20);
    if h2c_clear_affine(E_T + 22, E_A) == 1 {
        ep_zero(out, 128);
    } else {
        ep_fp_out(out, E_T + 22);
        ep_fp_out(out + 64, E_T + 23);
    }
    return 128;
}

@span(inp, n, out, 256)
fn ep_map_g2(inp: u64, n: u64, out: u64) -> u64 {
    if n != 128 {
        ep_err = 1;
        return 0;
    }
    if ep_fp_in(E_T + 20, inp) == 0 || ep_fp_in(E_T + 21, inp + 64) == 0 {
        ep_err = 2;
        return 0;
    }
    h2g_map_proj(E_A, E_T + 20);
    h2g_clear(E_A, E_A);
    ep_g2_out(out, E_A);
    return 256;
}

@total fn eip2537_k(op: u64, n: u64) -> u64 {
    if op == 12 {
        return n / 160;
    }
    if op == 14 {
        return n / 288;
    }
    if op == 15 {
        return n / 384;
    }
    return 1;
}

// n <= 160000000 (10^6 G1 MSM pairs, the loops' fuel)
@span(inp, n, out, 256) @pre(n <= 160000000)
fn bls2537_call(op: u64, inp: u64, n: u64, out: u64) -> u64 {
    ep_err = 0;
    if op == 11 {
        return ep_g1add(inp, n, out);
    }
    if op == 12 {
        return ep_g1msm(inp, n, out);
    }
    if op == 13 {
        return ep_g2add(inp, n, out);
    }
    if op == 14 {
        return ep_g2msm(inp, n, out);
    }
    if op == 15 {
        return ep_pairing(inp, n, out);
    }
    if op == 16 {
        return ep_map_g1(inp, n, out);
    }
    if op == 17 {
        return ep_map_g2(inp, n, out);
    }
    ep_err = 5;
    return 0;
}
