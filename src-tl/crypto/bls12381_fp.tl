// BLS12-381 base field Fp (p = 0x1a0111ea...aaab, 381 bits) in tl0.
//
// An element is a slot of the global pool fe: 6 limbs of 64 bits, little
// endian, in Montgomery form (x * 2^384 mod p), always fully reduced (< p).
// The products use the selfhost compiler's mulhi / adc / sbb / carry
// intrinsics (bls12381_fpmul.tl). Every function that may see secret data
// is ct_: no branches, no division, fixed loops, mask selects.
//
// A raw slot holds a plain (non-Montgomery) 384-bit value in the same 6
// limbs: scalars, compressed points (48 bytes, flags in the top bits of
// limb 5), constants before conversion.
//
// Slots 0..51 hold the raw constants of bls12381_consts.tl (K_*), then the
// Montgomery constants below; the higher layers own fixed temp ranges.

const NL = 6;
const BFP_LW = 64;
const ALL1 = 18446744073709551615;
const NSLOT = 16384;
// Slot bounds of the @pre contracts: an Fp2 (Fp4, Fp6, 16-entry table) at
// slot s takes s .. s + 1 (+ 3, + 5, + 15), all below NSLOT.
const BFP_NS2 = NSLOT - 1;
const BFP_NS4 = NSLOT - 3;
const BFP_NS6 = NSLOT - 5;
const BFP_NS16 = NSLOT - 15;
// bls12381_curve.tl: a G1 Jacobian point at slot s takes s .. s + 2;
// ladder temps take 7 and 14 slots; a lookup table of n <= 16 points of
// m <= 6 slots stays below 96.
const BFP_NS3 = NSLOT - 2;
const BFP_NS7 = NSLOT - 6;
const BFP_NS14 = NSLOT - 13;
const BFP_NS96 = NSLOT - 95;

@slots(fe, 1) const S_ONE = 52;
@slots(fe, 1) const S_ZERO = 53;
@slots(fe, 1) const S_B1M = 54;
@slots(fe, 1) const S_B31M = 55;
@slots(fe, 2) const S_B2M = 56;
@slots(fe, 2) const S_B32M = 58;
@slots(fe, 1) const S_RAW1 = 60;
@slots(fe, 1) const S_NEG1 = 61;
@slots(fe, 36) const S_GAM = 64;
// Endomorphism constants (bls_init): beta = gamma_{2,2} (a cube root of
// unity in Fp, sigma(x, y) = (beta x, y) on G1) and the psi coefficients
// 1/gamma_{1,2}, 1/gamma_{1,3} (psi(x, y) = (conj(x) / gamma_{1,2},
// conj(y) / gamma_{1,3}) on the twist).
@slots(fe, 1) const S_BETA = 114;
@slots(fe, 2) const S_PSIX = 116;
@slots(fe, 2) const S_PSIY = 118;

// Fp temps (used only by the functions in this file).
@slots(fe, 2) const S_FPT = 112;
// bls4: raw (p - 3) / 4 (fp2_sqrt), Montgomery 1/2, and the pow tables:
// BFP_TAB 6608..6623 (ct_fp_pow), BFP_PT 6624..6640 (fp_pow_pub).
@slots(fe, 1) const S_PM34 = 120;
@slots(fe, 1) const S_HALFM = 121;
@slots(fe, 16) const BFP_TAB = 6608;
@slots(fe, 17) const BFP_PT = 6624;
// Slots 12800..12807: bls12381_fpmul.tl's temps; 12808..12823:
// bls12381_h2c.tl's (H_XDP); 12824..13311 are free for drivers;
// 13312..14751: bls12381_eip2537.tl's Pippenger points, products and temps
// (EM_PT1 ..); 14848..15103: bls12381_curve.tl's scalar multiplication
// (SM_T, the tables of ct_g1_mul / ct_g2_mul); 15104..15359:
// bls12381_h2c.tl's and bls12381_h2c_g2.tl's cofactor clearing chains,
// constants and temps (H_JT ..).

// The wide pool of the lazy-reduction paths (ct_fp2_mulw, ct_fpw2_*,
// ct_fp_redcw in bls12381_fpmul.tl): BFW_NSLOT slots of BFW_LIMBS limbs,
// each a two's complement integer. Ranges: 0..13 tower Fp6 (W6), 16..39
// tower Fp12 (W12), 40..79 pairing sparse line (BW_LN), 80..93 (BW_CY) the
// Miller doubling step, 96..99 bls12381_fpmul.tl's temps.
const BFW_LIMBS = 13;
const BFW_NSLOT = 100;
// Wide Fp2 and Fp6 slots w take w .. w + 1 and w .. w + 5.
const BFW_NS2 = BFW_NSLOT - 1;
const BFW_NS6 = BFW_NSLOT - 5;

// bfp_fe_at: laid out right before fe (zeroed vars follow declaration
// order, 8-aligned), so fe starts at bufaddr(bfp_fe_at) + 8 and bfw at
// bufaddr(bfp_bfw_at) + 8; bls12381_jit.tl checks that before relying on it.
var bfp_fe_at: [u8; 8];
var fe: [u64; 98304];
var bfp_bfw_at: [u8; 8];
var bfw: [u64; 1300];

// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fp_neg(d: u64, a: u64) -> u64 {
    ct_fp_sub(d, S_ZERO, a);
    return 0;
}

// ct_fp_mul, ct_fp_sqr, ct_fp_mul2, ct_fp_copy, ct_fp_select, ct_fp_add,
// ct_fp_addnr and ct_fp_sub are straight-line code in bls12381_fpmul.tl.

// 1 if a == b (limbwise; both reduced).
// ct-public: a b
@slots(fe, a, b)
@pre(a < NSLOT && b < NSLOT)
fn ct_fp_eq(a: u64, b: u64) -> u64 {
    let x = 0;
    let i = 0;
    while i < NL fuel 6 {
        x = x | (fe[a * NL + i] ^ fe[b * NL + i]);
        i = i + 1;
    }
    // x | -x has its top bit set exactly when x != 0.
    return ((x | wsub(0, x)) >> 63) ^ 1;
}

// ct-public: a
@slots(fe, a)
@pre(a < NSLOT)
fn ct_fp_is_zero(a: u64) -> u64 {
    return ct_fp_eq(a, S_ZERO);
}

// d = table[idx] for the 16 slots table..table+15, reading every entry
// (masked), so the address pattern does not depend on idx.
// ct-public: d table
@slots(fe, d, table)
@pre(d < NSLOT && table < BFP_NS16)
fn ct_fp_lookup16(d: u64, table: u64, idx: u64) -> u64 {
    let r0 = 0;
    let r1 = 0;
    let r2 = 0;
    let r3 = 0;
    let r4 = 0;
    let r5 = 0;
    let j = 0;
    while j < 16 fuel 16 {
        let m = wsub(0, ((j ^ idx) | wsub(0, j ^ idx)) >> 63 ^ 1);
        let o = (table + j) * NL;
        r0 = r0 | (fe[o + 0] & m);
        r1 = r1 | (fe[o + 1] & m);
        r2 = r2 | (fe[o + 2] & m);
        r3 = r3 | (fe[o + 3] & m);
        r4 = r4 | (fe[o + 4] & m);
        r5 = r5 | (fe[o + 5] & m);
        j = j + 1;
    }
    let od = d * NL;
    fe[od + 0] = r0;
    fe[od + 1] = r1;
    fe[od + 2] = r2;
    fe[od + 3] = r3;
    fe[od + 4] = r4;
    fe[od + 5] = r5;
    return 0;
}

// d = a^e, e a raw (non-Montgomery) exponent slot; all 384 bits scanned
// in 96 fixed 4-bit windows (4 squarings, one masked table lookup and one
// multiplication each). Uses S_FPT, S_FPT+1 and BFP_TAB..BFP_TAB+15.
// ct-public: d a e
@slots(fe, d, a, e)
@pre(d < NSLOT && a < NSLOT && e < NSLOT)
fn ct_fp_pow(d: u64, a: u64, e: u64) -> u64 {
    ct_fp_copy(BFP_TAB, S_ONE);
    ct_fp_copy(BFP_TAB + 1, a);
    let j = 2;
    while j < 16 fuel 14 {
        ct_fp_mul(BFP_TAB + j, BFP_TAB + j - 1, BFP_TAB + 1);
        j = j + 1;
    }
    ct_fp_copy(S_FPT, S_ONE);
    let i = 0;
    while i < NL fuel 6 {
        let wl = fe[e * NL + 5 - i];
        let k = 0;
        while k < 16 fuel 16 {
            let w = (wl >> (60 - 4 * k)) & 15;
            ct_fp_sqr(S_FPT, S_FPT);
            ct_fp_sqr(S_FPT, S_FPT);
            ct_fp_sqr(S_FPT, S_FPT);
            ct_fp_sqr(S_FPT, S_FPT);
            ct_fp_lookup16(S_FPT + 1, BFP_TAB, w);
            ct_fp_mul(S_FPT, S_FPT, S_FPT + 1);
            k = k + 1;
        }
        i = i + 1;
    }
    ct_fp_copy(d, S_FPT);
    return 0;
}

// d = a^e for public a and e (decompression, verification): 4-bit fixed
// windows with a direct table index, skipping zero windows and the leading
// squarings. Uses BFP_PT..BFP_PT+16; d may alias a.
@slots(fe, d, a, e)
@pre(d < NSLOT && a < NSLOT && e < NSLOT)
fn fp_pow_pub_tl(d: u64, a: u64, e: u64) -> u64 {
    let acc = BFP_PT + 16;
    ct_fp_copy(BFP_PT + 1, a);
    let j = 2;
    while j < 16 fuel 14 {
        ct_fp_mul(BFP_PT + j, BFP_PT + j - 1, BFP_PT + 1);
        j = j + 1;
    }
    let started = 0;
    let i = 0;
    while i < 96 fuel 96 {
        let bp = (95 - i) * 4;
        let w = (fe[e * NL + bp / 64] >> (bp % 64)) & 15;
        if started == 1 {
            ct_fp_sqr(acc, acc);
            ct_fp_sqr(acc, acc);
            ct_fp_sqr(acc, acc);
            ct_fp_sqr(acc, acc);
            if w != 0 {
                ct_fp_mul(acc, acc, BFP_PT + w);
            }
        } else {
            if w != 0 {
                ct_fp_copy(acc, BFP_PT + w);
                started = 1;
            }
        }
        i = i + 1;
    }
    if started == 0 {
        ct_fp_copy(acc, S_ONE);
    }
    ct_fp_copy(d, acc);
    return 0;
}

// ---- inversion by safegcd: Bernstein-Yang divsteps in the half-delta form
// of libsecp256k1's modinv64 (the tl0 body of bls12381_jit.tl's
// bj_gen_rinv kernel, step for step). f = p, g = a, d = 0, e = 1 keep
// f = d a and g = e a (mod p); each batch runs 59 divsteps on the low
// words, building the 2x2 transition matrix u v q r scaled by 2^62, then
// applies it to (f, g) (exact division by 2^62) and to (d, e) (mod p: add
// the multiple of p that clears the low 62 bits). 15 batches = 885
// divsteps, past floor((45907 * 381 + 30179) / 19929) = 879, the hddivsteps
// bound for 0 <= g <= f <= p < 2^381 (sipa/safegcd-bounds), so g ends at 0
// and f at +-1: a^-1 = +-d. a = 0 keeps d = 0. Values are 7 signed 62-bit
// limbs (0..5 in [0, 2^62), limb 6 signed); d, e stay in (-2p, p).
const BFI_M62 = 4611686018427387903;
const BFI_NB = 15;
const BFI_NS = 59;
var bfi_f: [u64; 7];
var bfi_g: [u64; 7];
var bfi_d: [u64; 7];
var bfi_e: [u64; 7];
// p in 62-bit limbs, then p^-1 mod 2^62 (ct_bfi_load).
var bfi_p: [u64; 8];
// The batch's matrix u v q r, and two signed 128-bit accumulators.
var bfi_m: [u64; 4];
var bfi_acc: [u64; 4];

// The high word of the signed product a b.
@total fn ct_bfi_smulhi(a: u64, b: u64) -> u64 {
    let h = mulhi(a, b);
    h = wsub(h, b & wsub(0, a >> 63));
    h = wsub(h, a & wsub(0, b >> 63));
    return h;
}

// acc[k], acc[k + 1] (signed 128-bit) += x a + y b.
// ct-public: k
fn ct_bfi_mac(k: u64, x: u64, a: u64, y: u64, b: u64) -> u64 {
    let l0 = wmul(x, a);
    let h0 = ct_bfi_smulhi(x, a);
    let l1 = wmul(y, b);
    let h1 = ct_bfi_smulhi(y, b);
    let lo = bfi_acc[k];
    let hi = bfi_acc[k + 1];
    lo = adc(lo, l0, 0);
    hi = adc(hi, h0, carry());
    lo = adc(lo, l1, 0);
    hi = adc(hi, h1, carry());
    bfi_acc[k] = lo;
    bfi_acc[k + 1] = hi;
    return 0;
}

// acc[k], acc[k + 1] >>= 62 (arithmetic); returns the low 62 bits it drops.
// ct-public: k
fn ct_bfi_shr(k: u64) -> u64 {
    let lo = bfi_acc[k];
    let hi = bfi_acc[k + 1];
    bfi_acc[k] = (lo >> 62) | (hi << 2);
    bfi_acc[k + 1] = (hi >> 62) | (wsub(0, hi >> 63) << 2);
    return lo & BFI_M62;
}

// f = p, g = a mod p (a < 2p: one conditional subtraction), d = 0, e = 1,
// and bfi_p.
// ct-public: a
@slots(fe, a)
@pre(a < NSLOT)
fn ct_bfi_load(a: u64) -> u64 {
    let o = a * NL;
    let x0 = fe[o + 0];
    let x1 = fe[o + 1];
    let x2 = fe[o + 2];
    let x3 = fe[o + 3];
    let x4 = fe[o + 4];
    let x5 = fe[o + 5];
    let y0 = sbb(x0, BFP_P0, 0);
    let y1 = sbb(x1, BFP_P1, carry());
    let y2 = sbb(x2, BFP_P2, carry());
    let y3 = sbb(x3, BFP_P3, carry());
    let y4 = sbb(x4, BFP_P4, carry());
    let y5 = sbb(x5, BFP_P5, carry());
    let m = wsub(0, carry());
    let n = not(m);
    x0 = (x0 & m) | (y0 & n);
    x1 = (x1 & m) | (y1 & n);
    x2 = (x2 & m) | (y2 & n);
    x3 = (x3 & m) | (y3 & n);
    x4 = (x4 & m) | (y4 & n);
    x5 = (x5 & m) | (y5 & n);
    bfi_g[0] = x0 & BFI_M62;
    bfi_g[1] = ((x0 >> 62) | (x1 << 2)) & BFI_M62;
    bfi_g[2] = ((x1 >> 60) | (x2 << 4)) & BFI_M62;
    bfi_g[3] = ((x2 >> 58) | (x3 << 6)) & BFI_M62;
    bfi_g[4] = ((x3 >> 56) | (x4 << 8)) & BFI_M62;
    bfi_g[5] = ((x4 >> 54) | (x5 << 10)) & BFI_M62;
    bfi_g[6] = x5 >> 52;
    bfi_p[0] = BFP_P0 & BFI_M62;
    bfi_p[1] = ((BFP_P0 >> 62) | (BFP_P1 << 2)) & BFI_M62;
    bfi_p[2] = ((BFP_P1 >> 60) | (BFP_P2 << 4)) & BFI_M62;
    bfi_p[3] = ((BFP_P2 >> 58) | (BFP_P3 << 6)) & BFI_M62;
    bfi_p[4] = ((BFP_P3 >> 56) | (BFP_P4 << 8)) & BFI_M62;
    bfi_p[5] = ((BFP_P4 >> 54) | (BFP_P5 << 10)) & BFI_M62;
    bfi_p[6] = BFP_P5 >> 52;
    // p^-1 mod 2^64 by Newton (p0 p0 = 1 mod 8; each step doubles the bits)
    let v = BFP_P0;
    let i = 0;
    while i < 5 fuel 5 {
        v = wmul(v, wsub(2, wmul(BFP_P0, v)));
        i = i + 1;
    }
    bfi_p[7] = v & BFI_M62;
    i = 0;
    while i < 7 fuel 7 {
        bfi_f[i] = bfi_p[i];
        bfi_d[i] = 0;
        bfi_e[i] = 0;
        i = i + 1;
    }
    bfi_e[0] = 1;
    return 0;
}

// BFI_NS divsteps on the low limbs of f and g (zeta = -(delta + 1/2),
// -1 at the start): the matrix into bfi_m, returns the new zeta.
@total fn ct_bfi_divsteps(zeta: u64) -> u64 {
    let f = bfi_f[0];
    let g = bfi_g[0];
    let u = 8;
    let v = 0;
    let q = 0;
    let r = 8;
    let z = zeta;
    let i = 0;
    while i < BFI_NS fuel 59 {
        // m2: g odd; c: g odd and zeta < 0 (swap)
        let m2 = wsub(0, g & 1);
        let c = wsub(0, z >> 63) & m2;
        g = wadd(g, wsub(f ^ c, c) & m2);
        q = wadd(q, wsub(u ^ c, c) & m2);
        r = wadd(r, wsub(v ^ c, c) & m2);
        z = wsub(z ^ c, 1);
        f = wadd(f, g & c);
        u = wadd(u, q & c);
        v = wadd(v, r & c);
        g = g >> 1;
        u = u << 1;
        v = v << 1;
        i = i + 1;
    }
    bfi_m[0] = u;
    bfi_m[1] = v;
    bfi_m[2] = q;
    bfi_m[3] = r;
    return z;
}

// (f, g) = (u f + v g, q f + r g) / 2^62.
fn ct_bfi_fg() -> u64 {
    let u = bfi_m[0];
    let v = bfi_m[1];
    let q = bfi_m[2];
    let r = bfi_m[3];
    bfi_acc[0] = 0;
    bfi_acc[1] = 0;
    bfi_acc[2] = 0;
    bfi_acc[3] = 0;
    ct_bfi_mac(0, u, bfi_f[0], v, bfi_g[0]);
    ct_bfi_mac(2, q, bfi_f[0], r, bfi_g[0]);
    ct_bfi_shr(0);
    ct_bfi_shr(2);
    let i = 1;
    while i < 7 fuel 6 {
        ct_bfi_mac(0, u, bfi_f[i], v, bfi_g[i]);
        ct_bfi_mac(2, q, bfi_f[i], r, bfi_g[i]);
        bfi_f[i - 1] = ct_bfi_shr(0);
        bfi_g[i - 1] = ct_bfi_shr(2);
        i = i + 1;
    }
    bfi_f[6] = bfi_acc[0];
    bfi_g[6] = bfi_acc[2];
    return 0;
}

// (d, e) = (u d + v e + md p, q d + r e + me p) / 2^62, md and me chosen so
// the low 62 bits vanish, plus p in each for a negative d or e (keeps both
// in (-2p, p)).
fn ct_bfi_de() -> u64 {
    let u = bfi_m[0];
    let v = bfi_m[1];
    let q = bfi_m[2];
    let r = bfi_m[3];
    let sd = wsub(0, bfi_d[6] >> 63);
    let se = wsub(0, bfi_e[6] >> 63);
    let md = wadd(u & sd, v & se);
    let me = wadd(q & sd, r & se);
    bfi_acc[0] = 0;
    bfi_acc[1] = 0;
    bfi_acc[2] = 0;
    bfi_acc[3] = 0;
    ct_bfi_mac(0, u, bfi_d[0], v, bfi_e[0]);
    ct_bfi_mac(2, q, bfi_d[0], r, bfi_e[0]);
    md = wsub(md, wadd(wmul(bfi_p[7], bfi_acc[0]), md) & BFI_M62);
    me = wsub(me, wadd(wmul(bfi_p[7], bfi_acc[2]), me) & BFI_M62);
    ct_bfi_mac(0, md, bfi_p[0], 0, 0);
    ct_bfi_mac(2, me, bfi_p[0], 0, 0);
    ct_bfi_shr(0);
    ct_bfi_shr(2);
    let i = 1;
    while i < 7 fuel 6 {
        ct_bfi_mac(0, u, bfi_d[i], v, bfi_e[i]);
        ct_bfi_mac(0, md, bfi_p[i], 0, 0);
        ct_bfi_mac(2, q, bfi_d[i], r, bfi_e[i]);
        ct_bfi_mac(2, me, bfi_p[i], 0, 0);
        bfi_d[i - 1] = ct_bfi_shr(0);
        bfi_e[i - 1] = ct_bfi_shr(2);
        i = i + 1;
    }
    bfi_d[6] = bfi_acc[0];
    bfi_e[6] = bfi_acc[2];
    return 0;
}

// Slot s = d f mod p (f = +-1 at the end, d in (-2p, p)), fully reduced:
// d as 7 two's complement words, + p if negative, negated if f < 0, + p
// if negative.
// ct-public: s
@slots(fe, s)
@pre(s < NSLOT)
fn ct_bfi_out(s: u64) -> u64 {
    let w0 = bfi_d[0] | (bfi_d[1] << 62);
    let w1 = (bfi_d[1] >> 2) | (bfi_d[2] << 60);
    let w2 = (bfi_d[2] >> 4) | (bfi_d[3] << 58);
    let w3 = (bfi_d[3] >> 6) | (bfi_d[4] << 56);
    let w4 = (bfi_d[4] >> 8) | (bfi_d[5] << 54);
    let w5 = (bfi_d[5] >> 10) | (bfi_d[6] << 52);
    let w6 = (bfi_d[6] >> 12) | (wsub(0, bfi_d[6] >> 63) << 52);
    let m = wsub(0, w6 >> 63);
    w0 = adc(w0, BFP_P0 & m, 0);
    w1 = adc(w1, BFP_P1 & m, carry());
    w2 = adc(w2, BFP_P2 & m, carry());
    w3 = adc(w3, BFP_P3 & m, carry());
    w4 = adc(w4, BFP_P4 & m, carry());
    w5 = adc(w5, BFP_P5 & m, carry());
    w6 = adc(w6, 0, carry());
    let n = wsub(0, bfi_f[6] >> 63);
    w0 = sbb(w0 ^ n, n, 0);
    w1 = sbb(w1 ^ n, n, carry());
    w2 = sbb(w2 ^ n, n, carry());
    w3 = sbb(w3 ^ n, n, carry());
    w4 = sbb(w4 ^ n, n, carry());
    w5 = sbb(w5 ^ n, n, carry());
    w6 = sbb(w6 ^ n, n, carry());
    m = wsub(0, w6 >> 63);
    w0 = adc(w0, BFP_P0 & m, 0);
    w1 = adc(w1, BFP_P1 & m, carry());
    w2 = adc(w2, BFP_P2 & m, carry());
    w3 = adc(w3, BFP_P3 & m, carry());
    w4 = adc(w4, BFP_P4 & m, carry());
    w5 = adc(w5, BFP_P5 & m, carry());
    let o = s * NL;
    fe[o + 0] = w0;
    fe[o + 1] = w1;
    fe[o + 2] = w2;
    fe[o + 3] = w3;
    fe[o + 4] = w4;
    fe[o + 5] = w5;
    return 0;
}

// d = 1 / a (Montgomery in and out: safegcd gives (a R)^-1, two products
// by the raw R^2 make it a^-1 R); 0 for a = 0. a < 2p; d may alias a.
// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fp_inv_tl(d: u64, a: u64) -> u64 {
    ct_bfi_load(a);
    let z = wsub(0, 1);
    let i = 0;
    while i < BFI_NB fuel 15 {
        z = ct_bfi_divsteps(z);
        ct_bfi_fg();
        ct_bfi_de();
        i = i + 1;
    }
    ct_bfi_out(d);
    ct_fp_mul(d, d, K_R2);
    ct_fp_mul(d, d, K_R2);
    return 0;
}

// a^((p+1)/4): the square root of a when a is a square.
// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fp_sqrt_cand_tl(d: u64, a: u64) -> u64 {
    ct_fp_pow(d, a, K_SQ);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fp_to_mont(d: u64, a: u64) -> u64 {
    ct_fp_mul(d, a, K_R2);
    return 0;
}

// ct-public: d a
@slots(fe, d, a)
@pre(d < NSLOT && a < NSLOT)
fn ct_fp_from_mont(d: u64, a: u64) -> u64 {
    ct_fp_mul(d, a, S_RAW1);
    return 0;
}

// Raw slot compare: 1 if a > b (both raw or both Montgomery-decoded).
@slots(fe, a, b)
@pre(a < NSLOT && b < NSLOT)
fn fp_raw_gt(a: u64, b: u64) -> u64 {
    let i = 0;
    while i < NL fuel 6 {
        let x = fe[a * NL + 5 - i];
        let y = fe[b * NL + 5 - i];
        if x > y {
            return 1;
        }
        if x < y {
            return 0;
        }
        i = i + 1;
    }
    return 0;
}

@slots(fe, d)
@pre(d < NSLOT)
fn fp_zero_raw(d: u64) -> u64 {
    let i = 0;
    while i < NL fuel 6 {
        fe[d * NL + i] = 0;
        i = i + 1;
    }
    return 0;
}

// x = x * 16 + h on a raw slot (h < 16; the top 4 bits fall off).
@slots(fe, d)
@pre(d < NSLOT)
fn fp_push_hex(d: u64, h: u64) -> u64 {
    let c = h;
    let i = 0;
    while i < NL fuel 6 {
        let v = fe[d * NL + i];
        fe[d * NL + i] = (v << 4) | c;
        c = v >> 60;
        i = i + 1;
    }
    return 0;
}

// Byte j (little endian, j < 48) of raw slot a.
@slots(fe, a)
@pre(a < NSLOT && j < 48)
fn fp_raw_byte(a: u64, j: u64) -> u64 {
    return (fe[a * NL + j / 8] >> (8 * (j % 8))) & 255;
}

// Bit i (i < 384) of raw slot a.
@slots(fe, a)
@pre(a < NSLOT && i < 384)
fn fp_raw_bit(a: u64, i: u64) -> u64 {
    return (fe[a * NL + i / 64] >> (i % 64)) & 1;
}

@total fn hexval(c: u64) -> u64 {
    if c >= '0' && c <= '9' {
        return c - '0';
    }
    if c >= 'a' && c <= 'f' {
        return c - 'a' + 10;
    }
    if c >= 'A' && c <= 'F' {
        return c - 'A' + 10;
    }
    return 99;
}

// Raw value of constant K into slot d.
@slots(fe, d)
@pre(d < NSLOT && k < BFP_K_COUNT)
fn fp_load_k(d: u64, k: u64) -> u64 {
    fp_zero_raw(d);
    let i = 0;
    while i < 96 fuel 96 {
        fp_push_hex(d, hexval(bls_khex[k * 96 + i]));
        i = i + 1;
    }
    return 0;
}

fn bls_init() -> u64 {
    let i = 0;
    while i < BFP_K_COUNT fuel 64 {
        fp_load_k(K_RAW + i, i);
        i = i + 1;
    }
    fp_zero_raw(S_ZERO);
    fp_zero_raw(S_RAW1);
    fe[S_RAW1 * NL] = 1;
    ct_fp_to_mont(S_ONE, S_RAW1);
    ct_fp_to_mont(S_B1M, K_B1);
    ct_fp_to_mont(S_B31M, K_B31);
    ct_fp_copy(S_B2M, S_B1M);
    ct_fp_copy(S_B2M + 1, S_B1M);
    ct_fp_copy(S_B32M, S_B31M);
    ct_fp_copy(S_B32M + 1, S_B31M);
    ct_fp_to_mont(S_NEG1, K_PM1);
    i = 0;
    while i < 36 fuel 36 {
        ct_fp_to_mont(S_GAM + i, K_G1_0_0 + i);
        i = i + 1;
    }
    ct_fp_copy(S_PM34, K_SQ);
    fe[S_PM34 * NL] = wsub(fe[K_SQ * NL], 1);
    ct_fp_add(S_HALFM, S_ONE, S_ONE);
    ct_fp_inv(S_HALFM, S_HALFM);
    ct_fp_copy(S_BETA, S_GAM + 16);
    ct_fp2_inv(S_PSIX, S_GAM + 4);
    ct_fp2_inv(S_PSIY, S_GAM + 6);
    return 0;
}
