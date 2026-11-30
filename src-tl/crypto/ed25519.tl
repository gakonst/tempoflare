// Ed25519 (RFC 8032) in tl0, with commonware's verification rules: the
// identity signatures of the commonware p2p handshake between Tempo
// validators (commonware-cryptography 2026.10.0, whose ed25519 module
// vendors ed25519-consensus on curve25519-dalek, i.e. ZIP215).
//
// Build: crypto/sha512.tl crypto/ed25519.tl YOURS.tl.
// API (arena addresses; returns 0 unless noted):
//   ed25519_pubkey(sk32, out32)            32-byte seed -> public key
//   ed25519_sign(sk32, msg, n, out64)      RFC 8032 signature R || s
//   ed25519_verify(pk32, msg, n, sig64)    0 valid, 2 invalid
//   ed25519_sign_ns / ed25519_verify_ns(.., ns, nslen, msg, n, ..): the
//     same over commonware's union_unique(ns, msg) = varint(nslen) || ns ||
//     msg (what commonware's Signer::sign / Verifier::verify sign), hashed
//     in a stream without copying.
//
// Verification rules (ed25519-consensus / ZIP215, matched exactly):
//   * A and R decode like dalek's CompressedEdwardsY::decompress: y is the
//     low 255 bits taken mod p (non-canonical y >= p ACCEPTED), x the root
//     of (y^2-1)/(dy^2+1) (no root -> invalid), negated when bit 255 is set
//     (x = 0 with bit 255 set ACCEPTED);
//   * s must be < l (else invalid);
//   * k = SHA-512(R_bytes || A_bytes || M) mod l over the original bytes;
//   * cofactored equation [8]([s]B - [k]A - R) = identity: small-order and
//     mixed-order A and R are accepted.
//   Signing is RFC 8032's (s = r + k a mod l, a the clamped scalar).
//
// Field: GF(2^255-19) as ten 26-bit limbs in u64 words (radix 2^26, 260
// bits; limb 9 kept below 2^21 by folding bit 255 as 19), slots of the pool
// edf. Every add/sub/mul output is carried, so mul inputs are < 2^26 + small
// and a column of ten products stays below 2^56; mul and sqr are unrolled
// (generated). Points are four consecutive slots X, Y, Z, T (extended
// twisted Edwards, a = -1), with the complete unified addition
// (add-2008-hwcd-3) and dbl-2008-hwcd. Scalars mod l are 16-bit limbs;
// reduction is bit-serial with masked conditional subtraction.
//
// Constant time: every ct_ function follows the lane convention and passes
// ctlint (the field, points, scalar reduction and multiply-add, the
// fixed-base multiplication over the table of 2^i B with masked moves, and
// the encoding with a fixed inversion chain). Signing's secrets only flow
// through ct_ functions and SHA-512 (ct_s5_block). Decoding and the
// verification's Shamir double-scalar loop work on public data and branch.
// Speed (CPU time, loaded host): sign ~1.35 ms
// (two fixed-base multiplications of 256 complete additions each), verify
// ~1.0 ms (Shamir: 256 doublings + ~192 additions), init (table of 2^i B)
// ~2 ms once. Next: 4-bit windows (signed digits) for both loops, a
// faster scalar reduction than bit-serial (~25k limb steps per call).
// Names are prefixed ed_ / ct_ed_ / ED_.

const ED_M26 = 67108863;
const ED_M21 = 2097151;
const ED_M36 = 68719476735;
const ED_ONES = 18446744073709551615;

// Field slots.
const ED_ZERO = 0;
const ED_ONE = 1;
const ED_D = 2;
const ED_D2 = 3;
const ED_SQM1 = 4;
const ED_BX = 5;
const ED_BY = 6;
const ED_TA = 32;
const ED_TI = 48;
const ED_TE = 56;
// Points (four slots each).
const ED_PB = 64;
const ED_PQ = 68;
const ED_PT = 72;
const ED_PA = 76;
const ED_PNA = 80;
const ED_PBA = 84;
const ED_PR = 88;
const ED_PS = 92;
// Table of 2^i B, i < 256.
const ED_BT = 128;
const ED_NSLOT = 1160;

// Every stored limb is carried: below 2^26 + 2 (limb 9 below 2^21), so the
// range 2^27 bounds the field ops' products; sums before their carry go
// through edt.
@range(134217727) var edf: [u64; 11600];
// ct_ed_add / ct_ed_sub's limbs before the carry: below 2R + 2^28 < 2^29.
@range(536870911) var edt: [u64; 10];
var edl: [u64; 16];
var edlb: [u8; 32];
// ct-public: setup flag
var ed_ready: u64;
var ed_in: [u8; 40];
var ed_out: [u8; 32];
// 16-bit limbs, or ct_ed_sc_muladd's column sums: at most
// 16 (2^16 - 1)^2 + 2^16 < 2^36 before its carry.
@range(137438953471) var edsc_w: [u64; 32];
var edsc_r: [u64; 16];
var edsc_d: [u64; 16];
var edsc_out: [u8; 32];
var ed_sb: [u8; 32];
var ed_ab: [u8; 32];
var ed_kb: [u8; 32];
var ed_rb: [u8; 32];
var ed_pf: [u8; 32];
var ed_pk: [u8; 32];
var ed_rr: [u8; 32];

// ---- field ----

// Carries the limbs in edt (below 2^29) into slot a: 26 bits, limb 9 21
// bits with 2^255 = 19, limb 1 at most 2^26. Limbs 0 and 1 stay in locals
// until the fold of limb 9's carry.
// ct-public: a
fn ct_ed_carry(a: u64) -> u64 {
    let t = edt[0];
    let l0 = t & ED_M26;
    let c = t >> 26;
    let t1 = edt[1] + c;
    let l1 = t1 & ED_M26;
    c = t1 >> 26;
    let i = 2;
    while i < 9 fuel 7 {
        let ti = edt[i] + c;
        c = ti >> 26;
        edf[a * 10 + i] = ti & ED_M26;
        i = i + 1;
    }
    let t9 = edt[9] + c;
    edf[a * 10 + 9] = t9 & ED_M21;
    let t0 = l0 + 19 * (t9 >> 21);
    edf[a * 10] = t0 & ED_M26;
    edf[a * 10 + 1] = l1 + (t0 >> 26);
    return 0;
}

// Carries slot a in place (ct_ed_carry of its own limbs).
// ct-public: a
fn ct_ed_recarry(a: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        edt[i] = edf[a * 10 + i];
        i = i + 1;
    }
    ct_ed_carry(a);
    return 0;
}

// ct-public: d a b
fn ct_ed_add(d: u64, a: u64, b: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        edt[i] = edf[a * 10 + i] + edf[b * 10 + i];
        i = i + 1;
    }
    ct_ed_carry(d);
    return 0;
}

// d = a + 4p - b (b carried, so each limb of 4p covers b's; limb 9 of a
// carried value is below 2^21, so its mask is the identity).
// ct-public: d a b
fn ct_ed_sub(d: u64, a: u64, b: u64) -> u64 {
    edt[0] = edf[a * 10] + 268435380 - edf[b * 10];
    let i = 1;
    while i < 9 fuel 8 {
        edt[i] = edf[a * 10 + i] + 268435452 - edf[b * 10 + i];
        i = i + 1;
    }
    edt[9] = edf[a * 10 + 9] + 8388604 - (edf[b * 10 + 9] & ED_M21);
    ct_ed_carry(d);
    return 0;
}

// d = a * b. Inputs carried (limbs < 2^26 + small, limb 9 < 2^21 + small),
// so each of the 19 product columns is below 10 * 2^52.1 < 2^56; they are
// carried into 20 limbs of 26 bits, the top ten folded back with
// 2^260 = 608 (mod p), and the result carried. d may alias a or b.
// ct-public: d a b
fn ct_ed_mul(d: u64, a: u64, b: u64) -> u64 {
    let a0 = edf[a * 10 + 0];
    let a1 = edf[a * 10 + 1];
    let a2 = edf[a * 10 + 2];
    let a3 = edf[a * 10 + 3];
    let a4 = edf[a * 10 + 4];
    let a5 = edf[a * 10 + 5];
    let a6 = edf[a * 10 + 6];
    let a7 = edf[a * 10 + 7];
    let a8 = edf[a * 10 + 8];
    let a9 = edf[a * 10 + 9];
    let b0 = edf[b * 10 + 0];
    let b1 = edf[b * 10 + 1];
    let b2 = edf[b * 10 + 2];
    let b3 = edf[b * 10 + 3];
    let b4 = edf[b * 10 + 4];
    let b5 = edf[b * 10 + 5];
    let b6 = edf[b * 10 + 6];
    let b7 = edf[b * 10 + 7];
    let b8 = edf[b * 10 + 8];
    let b9 = edf[b * 10 + 9];
    let t0 = a0 * b0;
    let t1 = a0 * b1 + a1 * b0;
    let t2 = a0 * b2 + a1 * b1 + a2 * b0;
    let t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
    let t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
    let t5 = a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0;
    let t6 = a0 * b6 + a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1 + a6 * b0;
    let t7 = a0 * b7 + a1 * b6 + a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2 + a6 * b1 + a7 * b0;
    let t8 = a0 * b8 + a1 * b7 + a2 * b6 + a3 * b5 + a4 * b4 + a5 * b3 + a6 * b2 + a7 * b1 + a8 * b0;
    let t9 = a0 * b9 + a1 * b8 + a2 * b7 + a3 * b6 + a4 * b5 + a5 * b4 + a6 * b3 + a7 * b2 + a8 * b1 + a9 * b0;
    let t10 = a1 * b9 + a2 * b8 + a3 * b7 + a4 * b6 + a5 * b5 + a6 * b4 + a7 * b3 + a8 * b2 + a9 * b1;
    let t11 = a2 * b9 + a3 * b8 + a4 * b7 + a5 * b6 + a6 * b5 + a7 * b4 + a8 * b3 + a9 * b2;
    let t12 = a3 * b9 + a4 * b8 + a5 * b7 + a6 * b6 + a7 * b5 + a8 * b4 + a9 * b3;
    let t13 = a4 * b9 + a5 * b8 + a6 * b7 + a7 * b6 + a8 * b5 + a9 * b4;
    let t14 = a5 * b9 + a6 * b8 + a7 * b7 + a8 * b6 + a9 * b5;
    let t15 = a6 * b9 + a7 * b8 + a8 * b7 + a9 * b6;
    let t16 = a7 * b9 + a8 * b8 + a9 * b7;
    let t17 = a8 * b9 + a9 * b8;
    let t18 = a9 * b9;
    let c = t0 >> 26;
    let h0 = t0 & ED_M26;
    t1 = t1 + c;
    c = t1 >> 26;
    let h1 = t1 & ED_M26;
    t2 = t2 + c;
    c = t2 >> 26;
    let h2 = t2 & ED_M26;
    t3 = t3 + c;
    c = t3 >> 26;
    let h3 = t3 & ED_M26;
    t4 = t4 + c;
    c = t4 >> 26;
    let h4 = t4 & ED_M26;
    t5 = t5 + c;
    c = t5 >> 26;
    let h5 = t5 & ED_M26;
    t6 = t6 + c;
    c = t6 >> 26;
    let h6 = t6 & ED_M26;
    t7 = t7 + c;
    c = t7 >> 26;
    let h7 = t7 & ED_M26;
    t8 = t8 + c;
    c = t8 >> 26;
    let h8 = t8 & ED_M26;
    t9 = t9 + c;
    c = t9 >> 26;
    let h9 = t9 & ED_M26;
    t10 = t10 + c;
    c = t10 >> 26;
    let h10 = t10 & ED_M26;
    t11 = t11 + c;
    c = t11 >> 26;
    let h11 = t11 & ED_M26;
    t12 = t12 + c;
    c = t12 >> 26;
    let h12 = t12 & ED_M26;
    t13 = t13 + c;
    c = t13 >> 26;
    let h13 = t13 & ED_M26;
    t14 = t14 + c;
    c = t14 >> 26;
    let h14 = t14 & ED_M26;
    t15 = t15 + c;
    c = t15 >> 26;
    let h15 = t15 & ED_M26;
    t16 = t16 + c;
    c = t16 >> 26;
    let h16 = t16 & ED_M26;
    t17 = t17 + c;
    c = t17 >> 26;
    let h17 = t17 & ED_M26;
    t18 = t18 + c;
    c = t18 >> 26;
    let h18 = t18 & ED_M26;
    let h19 = c;
    h0 = h0 + 608 * h10;
    h1 = h1 + 608 * h11;
    h2 = h2 + 608 * h12;
    h3 = h3 + 608 * h13;
    h4 = h4 + 608 * h14;
    h5 = h5 + 608 * h15;
    h6 = h6 + 608 * h16;
    h7 = h7 + 608 * h17;
    h8 = h8 + 608 * h18;
    h9 = h9 + 608 * h19;
    c = h0 >> 26;
    h0 = h0 & ED_M26;
    h1 = h1 + c;
    c = h1 >> 26;
    h1 = h1 & ED_M26;
    h2 = h2 + c;
    c = h2 >> 26;
    h2 = h2 & ED_M26;
    h3 = h3 + c;
    c = h3 >> 26;
    h3 = h3 & ED_M26;
    h4 = h4 + c;
    c = h4 >> 26;
    h4 = h4 & ED_M26;
    h5 = h5 + c;
    c = h5 >> 26;
    h5 = h5 & ED_M26;
    h6 = h6 + c;
    c = h6 >> 26;
    h6 = h6 & ED_M26;
    h7 = h7 + c;
    c = h7 >> 26;
    h7 = h7 & ED_M26;
    h8 = h8 + c;
    c = h8 >> 26;
    h8 = h8 & ED_M26;
    h9 = h9 + c;
    c = h9 >> 21;
    h9 = h9 & ED_M21;
    h0 = h0 + 19 * c;
    c = h0 >> 26;
    h0 = h0 & ED_M26;
    h1 = h1 + c;
    edf[d * 10 + 0] = h0;
    edf[d * 10 + 1] = h1;
    edf[d * 10 + 2] = h2;
    edf[d * 10 + 3] = h3;
    edf[d * 10 + 4] = h4;
    edf[d * 10 + 5] = h5;
    edf[d * 10 + 6] = h6;
    edf[d * 10 + 7] = h7;
    edf[d * 10 + 8] = h8;
    edf[d * 10 + 9] = h9;
    return 0;
}

// d = a * a: ct_ed_mul's columns with the cross products doubled.
// ct-public: d a
fn ct_ed_sqr(d: u64, a: u64) -> u64 {
    let a0 = edf[a * 10 + 0];
    let a1 = edf[a * 10 + 1];
    let a2 = edf[a * 10 + 2];
    let a3 = edf[a * 10 + 3];
    let a4 = edf[a * 10 + 4];
    let a5 = edf[a * 10 + 5];
    let a6 = edf[a * 10 + 6];
    let a7 = edf[a * 10 + 7];
    let a8 = edf[a * 10 + 8];
    let a9 = edf[a * 10 + 9];
    let t0 = a0 * a0;
    let t1 = 2 * (a0 * a1);
    let t2 = 2 * (a0 * a2) + a1 * a1;
    let t3 = 2 * (a0 * a3 + a1 * a2);
    let t4 = 2 * (a0 * a4 + a1 * a3) + a2 * a2;
    let t5 = 2 * (a0 * a5 + a1 * a4 + a2 * a3);
    let t6 = 2 * (a0 * a6 + a1 * a5 + a2 * a4) + a3 * a3;
    let t7 = 2 * (a0 * a7 + a1 * a6 + a2 * a5 + a3 * a4);
    let t8 = 2 * (a0 * a8 + a1 * a7 + a2 * a6 + a3 * a5) + a4 * a4;
    let t9 = 2 * (a0 * a9 + a1 * a8 + a2 * a7 + a3 * a6 + a4 * a5);
    let t10 = 2 * (a1 * a9 + a2 * a8 + a3 * a7 + a4 * a6) + a5 * a5;
    let t11 = 2 * (a2 * a9 + a3 * a8 + a4 * a7 + a5 * a6);
    let t12 = 2 * (a3 * a9 + a4 * a8 + a5 * a7) + a6 * a6;
    let t13 = 2 * (a4 * a9 + a5 * a8 + a6 * a7);
    let t14 = 2 * (a5 * a9 + a6 * a8) + a7 * a7;
    let t15 = 2 * (a6 * a9 + a7 * a8);
    let t16 = 2 * (a7 * a9) + a8 * a8;
    let t17 = 2 * (a8 * a9);
    let t18 = a9 * a9;
    let c = t0 >> 26;
    let h0 = t0 & ED_M26;
    t1 = t1 + c;
    c = t1 >> 26;
    let h1 = t1 & ED_M26;
    t2 = t2 + c;
    c = t2 >> 26;
    let h2 = t2 & ED_M26;
    t3 = t3 + c;
    c = t3 >> 26;
    let h3 = t3 & ED_M26;
    t4 = t4 + c;
    c = t4 >> 26;
    let h4 = t4 & ED_M26;
    t5 = t5 + c;
    c = t5 >> 26;
    let h5 = t5 & ED_M26;
    t6 = t6 + c;
    c = t6 >> 26;
    let h6 = t6 & ED_M26;
    t7 = t7 + c;
    c = t7 >> 26;
    let h7 = t7 & ED_M26;
    t8 = t8 + c;
    c = t8 >> 26;
    let h8 = t8 & ED_M26;
    t9 = t9 + c;
    c = t9 >> 26;
    let h9 = t9 & ED_M26;
    t10 = t10 + c;
    c = t10 >> 26;
    let h10 = t10 & ED_M26;
    t11 = t11 + c;
    c = t11 >> 26;
    let h11 = t11 & ED_M26;
    t12 = t12 + c;
    c = t12 >> 26;
    let h12 = t12 & ED_M26;
    t13 = t13 + c;
    c = t13 >> 26;
    let h13 = t13 & ED_M26;
    t14 = t14 + c;
    c = t14 >> 26;
    let h14 = t14 & ED_M26;
    t15 = t15 + c;
    c = t15 >> 26;
    let h15 = t15 & ED_M26;
    t16 = t16 + c;
    c = t16 >> 26;
    let h16 = t16 & ED_M26;
    t17 = t17 + c;
    c = t17 >> 26;
    let h17 = t17 & ED_M26;
    t18 = t18 + c;
    c = t18 >> 26;
    let h18 = t18 & ED_M26;
    let h19 = c;
    h0 = h0 + 608 * h10;
    h1 = h1 + 608 * h11;
    h2 = h2 + 608 * h12;
    h3 = h3 + 608 * h13;
    h4 = h4 + 608 * h14;
    h5 = h5 + 608 * h15;
    h6 = h6 + 608 * h16;
    h7 = h7 + 608 * h17;
    h8 = h8 + 608 * h18;
    h9 = h9 + 608 * h19;
    c = h0 >> 26;
    h0 = h0 & ED_M26;
    h1 = h1 + c;
    c = h1 >> 26;
    h1 = h1 & ED_M26;
    h2 = h2 + c;
    c = h2 >> 26;
    h2 = h2 & ED_M26;
    h3 = h3 + c;
    c = h3 >> 26;
    h3 = h3 & ED_M26;
    h4 = h4 + c;
    c = h4 >> 26;
    h4 = h4 & ED_M26;
    h5 = h5 + c;
    c = h5 >> 26;
    h5 = h5 & ED_M26;
    h6 = h6 + c;
    c = h6 >> 26;
    h6 = h6 & ED_M26;
    h7 = h7 + c;
    c = h7 >> 26;
    h7 = h7 & ED_M26;
    h8 = h8 + c;
    c = h8 >> 26;
    h8 = h8 & ED_M26;
    h9 = h9 + c;
    c = h9 >> 21;
    h9 = h9 & ED_M21;
    h0 = h0 + 19 * c;
    c = h0 >> 26;
    h0 = h0 & ED_M26;
    h1 = h1 + c;
    edf[d * 10 + 0] = h0;
    edf[d * 10 + 1] = h1;
    edf[d * 10 + 2] = h2;
    edf[d * 10 + 3] = h3;
    edf[d * 10 + 4] = h4;
    edf[d * 10 + 5] = h5;
    edf[d * 10 + 6] = h6;
    edf[d * 10 + 7] = h7;
    edf[d * 10 + 8] = h8;
    edf[d * 10 + 9] = h9;
    return 0;
}

// ct-public: d a
fn ct_ed_copy(d: u64, a: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        edf[d * 10 + i] = edf[a * 10 + i];
        i = i + 1;
    }
    return 0;
}

// d = flag ? a : d, flag in {0, 1}.
// ct-public: d a
fn ct_ed_cmov(d: u64, a: u64, flag: u64) -> u64 {
    let m = wsub(0, flag);
    let i = 0;
    while i < 10 fuel 10 {
        edf[d * 10 + i] = (edf[a * 10 + i] & m) | (edf[d * 10 + i] & (m ^ ED_ONES));
        i = i + 1;
    }
    return 0;
}

// a = a^(2^n), n public.
// ct-public: a n
fn ct_ed_sqrn(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 256 {
        ct_ed_sqr(a, a);
        i = i + 1;
    }
    return 0;
}

// Leaves z^(2^250 - 1) in ED_TI + 3 and z^11 in ED_TI + 1 (ref10's chain).
// ct-public: z
fn ct_ed_pow250(z: u64) -> u64 {
    let t = ED_TI;
    ct_ed_sqr(t, z);
    ct_ed_sqr(t + 4, t);
    ct_ed_sqr(t + 4, t + 4);
    ct_ed_mul(t + 2, t + 4, z);
    ct_ed_mul(t + 1, t + 2, t);
    ct_ed_sqr(t + 4, t + 1);
    ct_ed_mul(t + 3, t + 4, t + 2);
    ct_ed_copy(t + 4, t + 3);
    ct_ed_sqrn(t + 4, 5);
    ct_ed_mul(t + 3, t + 4, t + 3);
    ct_ed_copy(t + 5, t + 3);
    ct_ed_copy(t + 4, t + 3);
    ct_ed_sqrn(t + 4, 10);
    ct_ed_mul(t + 3, t + 4, t + 3);
    ct_ed_copy(t + 6, t + 3);
    ct_ed_copy(t + 4, t + 3);
    ct_ed_sqrn(t + 4, 20);
    ct_ed_mul(t + 4, t + 4, t + 3);
    ct_ed_sqrn(t + 4, 10);
    ct_ed_mul(t + 3, t + 4, t + 5);
    ct_ed_copy(t + 5, t + 3);
    ct_ed_copy(t + 4, t + 3);
    ct_ed_sqrn(t + 4, 50);
    ct_ed_mul(t + 3, t + 4, t + 3);
    ct_ed_copy(t + 6, t + 3);
    ct_ed_copy(t + 4, t + 3);
    ct_ed_sqrn(t + 4, 100);
    ct_ed_mul(t + 4, t + 4, t + 6);
    ct_ed_sqrn(t + 4, 50);
    ct_ed_mul(t + 3, t + 4, t + 5);
    return 0;
}

// d = z^(p-2) = 1/z (0 for 0). d must not be an ED_TI slot.
// ct-public: d z
fn ct_ed_inv(d: u64, z: u64) -> u64 {
    ct_ed_pow250(z);
    ct_ed_sqrn(ED_TI + 3, 5);
    ct_ed_mul(d, ED_TI + 3, ED_TI + 1);
    return 0;
}

// d = z^((p-5)/8) = z^(2^252 - 3).
// ct-public: d z
fn ct_ed_pow22523(d: u64, z: u64) -> u64 {
    ct_ed_pow250(z);
    ct_ed_sqrn(ED_TI + 3, 2);
    ct_ed_mul(d, ED_TI + 3, z);
    return 0;
}

// Reduces a to its canonical value < p in place (limbs exactly 26/21 bits).
// ct-public: a
fn ct_ed_freeze(a: u64) -> u64 {
    ct_ed_recarry(a);
    ct_ed_recarry(a);
    let c = (edf[a * 10] + 19) >> 26;
    let i = 1;
    while i < 9 fuel 8 {
        c = (edf[a * 10 + i] + c) >> 26;
        i = i + 1;
    }
    let q = (edf[a * 10 + 9] + c) >> 21;
    let t0 = edf[a * 10] + 19 * q;
    c = t0 >> 26;
    edf[a * 10] = t0 & ED_M26;
    i = 1;
    while i < 9 fuel 8 {
        let t = edf[a * 10 + i] + c;
        c = t >> 26;
        edf[a * 10 + i] = t & ED_M26;
        i = i + 1;
    }
    edf[a * 10 + 9] = (edf[a * 10 + 9] + c) & ED_M21;
    return 0;
}

// ed_out = the 32 little-endian bytes of canonical a (call ct_ed_freeze
// first). Reads one limb past a's slot, never using its bits.
// ct-public: a
fn ct_ed_pack(a: u64) -> u64 {
    let j = 0;
    while j < 32 fuel 32 {
        let k = (8 * j) / 26;
        let s = (8 * j) % 26;
        ed_out[j] = ((edf[a * 10 + k] >> s) | (edf[a * 10 + k + 1] << (26 - s))) & 255;
        j = j + 1;
    }
    return 0;
}

// d = the low 255 bits of ed_in[0..32] (bytes 32..39 are zero), unreduced.
// ct-public: d
fn ct_ed_unpack(d: u64) -> u64 {
    let i = 0;
    while i < 10 fuel 10 {
        let k = (26 * i) / 8;
        let s = (26 * i) % 8;
        let v = ed_in[k] | (ed_in[k + 1] << 8) | (ed_in[k + 2] << 16) | (ed_in[k + 3] << 24) | (ed_in[k + 4] << 32);
        edf[d * 10 + i] = (v >> s) & ED_M26;
        i = i + 1;
    }
    edf[d * 10 + 9] = edf[d * 10 + 9] & ED_M21;
    return 0;
}

// 1 if a = 0 mod p (a is frozen in place), else 0.
// ct-public: a
fn ct_ed_iszero(a: u64) -> u64 {
    ct_ed_freeze(a);
    let acc = 0;
    let i = 0;
    while i < 10 fuel 10 {
        acc = acc | edf[a * 10 + i];
        i = i + 1;
    }
    return 1 ^ ((acc | wsub(0, acc)) >> 63);
}

// ---- points ----

// d = p + q (complete for every pair of curve points). d may alias p, q.
// ct-public: d p q
fn ct_ed_padd(d: u64, p: u64, q: u64) -> u64 {
    let t = ED_TA;
    ct_ed_sub(t, p + 1, p);
    ct_ed_sub(t + 1, q + 1, q);
    ct_ed_mul(t, t, t + 1);
    ct_ed_add(t + 1, p + 1, p);
    ct_ed_add(t + 2, q + 1, q);
    ct_ed_mul(t + 1, t + 1, t + 2);
    ct_ed_mul(t + 2, p + 3, q + 3);
    ct_ed_mul(t + 2, t + 2, ED_D2);
    ct_ed_mul(t + 3, p + 2, q + 2);
    ct_ed_add(t + 3, t + 3, t + 3);
    ct_ed_sub(t + 4, t + 1, t);
    ct_ed_sub(t + 5, t + 3, t + 2);
    ct_ed_add(t + 6, t + 3, t + 2);
    ct_ed_add(t + 7, t + 1, t);
    ct_ed_mul(d, t + 4, t + 5);
    ct_ed_mul(d + 1, t + 6, t + 7);
    ct_ed_mul(d + 3, t + 4, t + 7);
    ct_ed_mul(d + 2, t + 5, t + 6);
    return 0;
}

// d = 2p. d may alias p.
// ct-public: d p
fn ct_ed_pdbl(d: u64, p: u64) -> u64 {
    let t = ED_TA;
    ct_ed_sqr(t, p);
    ct_ed_sqr(t + 1, p + 1);
    ct_ed_sqr(t + 2, p + 2);
    ct_ed_add(t + 2, t + 2, t + 2);
    ct_ed_add(t + 3, p, p + 1);
    ct_ed_sqr(t + 3, t + 3);
    ct_ed_sub(t + 3, t + 3, t);
    ct_ed_sub(t + 3, t + 3, t + 1);
    ct_ed_sub(t + 4, t + 1, t);
    ct_ed_sub(t + 5, t + 4, t + 2);
    ct_ed_add(t + 6, t, t + 1);
    ct_ed_sub(t + 6, ED_ZERO, t + 6);
    ct_ed_mul(d, t + 3, t + 5);
    ct_ed_mul(d + 1, t + 4, t + 6);
    ct_ed_mul(d + 3, t + 3, t + 6);
    ct_ed_mul(d + 2, t + 5, t + 4);
    return 0;
}

// ct-public: d
fn ct_ed_pid(d: u64) -> u64 {
    ct_ed_copy(d, ED_ZERO);
    ct_ed_copy(d + 1, ED_ONE);
    ct_ed_copy(d + 2, ED_ONE);
    ct_ed_copy(d + 3, ED_ZERO);
    return 0;
}

// ct-public: d p
fn ct_ed_pcopy(d: u64, p: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        ct_ed_copy(d + i, p + i);
        i = i + 1;
    }
    return 0;
}

// d = -p.
// ct-public: d p
fn ct_ed_pneg(d: u64, p: u64) -> u64 {
    ct_ed_sub(d, ED_ZERO, p);
    ct_ed_copy(d + 1, p + 1);
    ct_ed_copy(d + 2, p + 2);
    ct_ed_sub(d + 3, ED_ZERO, p + 3);
    return 0;
}

// ct-public: d p
fn ct_ed_pcmov(d: u64, p: u64, flag: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        ct_ed_cmov(d + i, p + i, flag);
        i = i + 1;
    }
    return 0;
}

// ed_out = the encoding of point p (y with x's parity in bit 255).
// ct-public: p
fn ct_ed_encode(p: u64) -> u64 {
    let t = ED_TE;
    ct_ed_inv(t, p + 2);
    ct_ed_mul(t + 1, p, t);
    ct_ed_mul(t + 2, p + 1, t);
    ct_ed_freeze(t + 1);
    ct_ed_freeze(t + 2);
    ct_ed_pack(t + 2);
    ed_out[31] = ed_out[31] | ((edf[(t + 1) * 10] & 1) << 7);
    return 0;
}

// ED_PQ = [ed_sb]B for a secret 256-bit little-endian scalar: one complete
// addition of each table point 2^i B, kept by a masked move when bit i is set.
fn ct_ed_smul_base() -> u64 {
    ct_ed_pid(ED_PQ);
    let i = 0;
    while i < 256 fuel 256 {
        ct_ed_padd(ED_PT, ED_PQ, ED_BT + 4 * i);
        let q = i / 8;
        let s = i % 8;
        ct_ed_pcmov(ED_PQ, ED_PT, (ed_sb[q] >> s) & 1);
        i = i + 1;
    }
    return 0;
}

// ---- setup ----

fn ed_init() -> u64 {
    let i = 0;
    while i < 11600 fuel 11600 {
        edf[i] = 0;
        i = i + 1;
    }
    edf[ED_ONE * 10] = 1;
    edf[ED_D * 10 + 0] = 56195235;
    edf[ED_D * 10 + 1] = 47411844;
    edf[ED_D * 10 + 2] = 25868126;
    edf[ED_D * 10 + 3] = 20251911;
    edf[ED_D * 10 + 4] = 28682;
    edf[ED_D * 10 + 5] = 31357478;
    edf[ED_D * 10 + 6] = 7604119;
    edf[ED_D * 10 + 7] = 66702899;
    edf[ED_D * 10 + 8] = 15608687;
    edf[ED_D * 10 + 9] = 1343707;
    edf[ED_D2 * 10 + 0] = 45281625;
    edf[ED_D2 * 10 + 1] = 27714825;
    edf[ED_D2 * 10 + 2] = 51736253;
    edf[ED_D2 * 10 + 3] = 40503822;
    edf[ED_D2 * 10 + 4] = 57364;
    edf[ED_D2 * 10 + 5] = 62714956;
    edf[ED_D2 * 10 + 6] = 15208238;
    edf[ED_D2 * 10 + 7] = 66296934;
    edf[ED_D2 * 10 + 8] = 31217375;
    edf[ED_D2 * 10 + 9] = 590262;
    edf[ED_SQM1 * 10 + 0] = 34513072;
    edf[ED_SQM1 * 10 + 1] = 59165138;
    edf[ED_SQM1 * 10 + 2] = 38243406;
    edf[ED_SQM1 * 10 + 3] = 1750207;
    edf[ED_SQM1 * 10 + 4] = 53429016;
    edf[ED_SQM1 * 10 + 5] = 58652137;
    edf[ED_SQM1 * 10 + 6] = 13633939;
    edf[ED_SQM1 * 10 + 7] = 58469549;
    edf[ED_SQM1 * 10 + 8] = 8409025;
    edf[ED_SQM1 * 10 + 9] = 712905;
    edf[ED_BX * 10 + 0] = 52811034;
    edf[ED_BX * 10 + 1] = 25909283;
    edf[ED_BX * 10 + 2] = 41626773;
    edf[ED_BX * 10 + 3] = 25318550;
    edf[ED_BX * 10 + 4] = 6892743;
    edf[ED_BX * 10 + 5] = 58046231;
    edf[ED_BX * 10 + 6] = 38675231;
    edf[ED_BX * 10 + 7] = 22018818;
    edf[ED_BX * 10 + 8] = 47435118;
    edf[ED_BX * 10 + 9] = 547405;
    edf[ED_BY * 10 + 0] = 40265304;
    edf[ED_BY * 10 + 1] = 26843545;
    edf[ED_BY * 10 + 2] = 40265318;
    edf[ED_BY * 10 + 3] = 26843545;
    edf[ED_BY * 10 + 4] = 40265318;
    edf[ED_BY * 10 + 5] = 26843545;
    edf[ED_BY * 10 + 6] = 40265318;
    edf[ED_BY * 10 + 7] = 26843545;
    edf[ED_BY * 10 + 8] = 40265318;
    edf[ED_BY * 10 + 9] = 1677721;
    edl[0] = 54253;
    edl[1] = 23797;
    edl[2] = 25370;
    edl[3] = 22546;
    edl[4] = 40150;
    edl[5] = 41719;
    edl[6] = 63966;
    edl[7] = 5342;
    edl[8] = 0;
    edl[9] = 0;
    edl[10] = 0;
    edl[11] = 0;
    edl[12] = 0;
    edl[13] = 0;
    edl[14] = 0;
    edl[15] = 4096;
    edlb[0] = 237;
    edlb[1] = 211;
    edlb[2] = 245;
    edlb[3] = 92;
    edlb[4] = 26;
    edlb[5] = 99;
    edlb[6] = 18;
    edlb[7] = 88;
    edlb[8] = 214;
    edlb[9] = 156;
    edlb[10] = 247;
    edlb[11] = 162;
    edlb[12] = 222;
    edlb[13] = 249;
    edlb[14] = 222;
    edlb[15] = 20;
    edlb[16] = 0;
    edlb[17] = 0;
    edlb[18] = 0;
    edlb[19] = 0;
    edlb[20] = 0;
    edlb[21] = 0;
    edlb[22] = 0;
    edlb[23] = 0;
    edlb[24] = 0;
    edlb[25] = 0;
    edlb[26] = 0;
    edlb[27] = 0;
    edlb[28] = 0;
    edlb[29] = 0;
    edlb[30] = 0;
    edlb[31] = 16;
    ct_ed_copy(ED_PB, ED_BX);
    ct_ed_copy(ED_PB + 1, ED_BY);
    ct_ed_copy(ED_PB + 2, ED_ONE);
    ct_ed_mul(ED_PB + 3, ED_BX, ED_BY);
    ct_ed_pcopy(ED_BT, ED_PB);
    i = 1;
    while i < 256 fuel 255 {
        ct_ed_pdbl(ED_BT + 4 * i, ED_BT + 4 * (i - 1));
        i = i + 1;
    }
    ed_ready = 1;
    return 0;
}

fn ed_setup() -> u64 {
    if ed_ready == 0 {
        ed_init();
    }
    return 0;
}

// ---- scalars mod l ----

// edsc_r = edsc_w (512 bits, 16-bit limbs) mod l: r = 2r + bit, then r -= l
// when that does not borrow (masked), from the top bit down.
fn ct_ed_sc_reduce() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        edsc_r[i] = 0;
        i = i + 1;
    }
    let n = 0;
    while n < 512 fuel 512 {
        let b = 511 - n;
        let q = b / 16;
        let s = b % 16;
        let c = (edsc_w[q] >> s) & 1;
        let j = 0;
        while j < 16 fuel 16 {
            let t = (edsc_r[j] << 1) | c;
            c = t >> 16;
            edsc_r[j] = t & 65535;
            j = j + 1;
        }
        let br = 0;
        j = 0;
        while j < 16 fuel 16 {
            let t = edsc_r[j] + 65536 - edl[j] - br;
            edsc_d[j] = t & 65535;
            br = 1 - (t >> 16);
            j = j + 1;
        }
        let m = wsub(0, 1 - br);
        j = 0;
        while j < 16 fuel 16 {
            edsc_r[j] = (edsc_d[j] & m) | (edsc_r[j] & (m ^ ED_ONES));
            j = j + 1;
        }
        n = n + 1;
    }
    i = 0;
    while i < 16 fuel 16 {
        edsc_out[2 * i] = edsc_r[i] & 255;
        edsc_out[2 * i + 1] = edsc_r[i] >> 8;
        i = i + 1;
    }
    return 0;
}

// edsc_out = the SHA-512 digest s5out (little endian) mod l.
fn ct_ed_sc_hash() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        edsc_w[i] = s5out[2 * i] | (s5out[2 * i + 1] << 8);
        i = i + 1;
    }
    ct_ed_sc_reduce();
    return 0;
}

// edsc_out = (ed_kb * ed_ab + ed_rb) mod l (ed_ab below 2^255, the others
// below l): 16x16 products of 16-bit limbs, columns below 2^37.
fn ct_ed_sc_muladd() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        edsc_w[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < 16 fuel 16 {
        let k = ed_kb[2 * i] | (ed_kb[2 * i + 1] << 8);
        let j = 0;
        while j < 16 fuel 16 {
            // the partial column sum is below 2^36: the mask is the identity
            edsc_w[i + j] = (edsc_w[i + j] & ED_M36) + k * (ed_ab[2 * j] | (ed_ab[2 * j + 1] << 8));
            j = j + 1;
        }
        edsc_w[i] = (edsc_w[i] & ED_M36) + (ed_rb[2 * i] | (ed_rb[2 * i + 1] << 8));
        i = i + 1;
    }
    let c = 0;
    i = 0;
    while i < 32 fuel 32 {
        let t = edsc_w[i] + c;
        edsc_w[i] = t & 65535;
        // t < 2^37 + 2^22, so c < 2^22: the mask is the identity
        c = (t >> 16) & 4194303;
        i = i + 1;
    }
    ct_ed_sc_reduce();
    return 0;
}

// ---- hashing helpers (lengths public) ----

// ct-entry
// ct-public: which
fn ed_hash_buf32(which: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        if which == 0 {
            sha512_byte(ed_rr[i]);
        } else if which == 1 {
            sha512_byte(ed_pk[i]);
        } else {
            sha512_byte(ed_pf[i]);
        }
        i = i + 1;
    }
    return 0;
}

// The signed payload: msg, or union_unique(ns, msg) when on.
// ct-entry
// ct-public: on ns nslen msg n
@span(ns, nslen, msg, n) @pre(nslen <= 1099511627776 && n <= 1099511627776)
fn ed_hash_msg(on: u64, ns: u64, nslen: u64, msg: u64, n: u64) -> u64 {
    if on != 0 {
        // varint(nslen): at most 6 bytes for nslen <= 2^40
        let v = nslen;
        let t = 0;
        while t < 10 && v >= 128 fuel 10 {
            sha512_byte((v & 127) | 128);
            v = v >> 7;
            t = t + 1;
        }
        sha512_byte(v & 127);
        sha512_update(ns, nslen);
    }
    sha512_update(msg, n);
    return 0;
}

// ---- API ----

// Expands the seed at sk: ed_ab = clamped scalar, ed_pf = prefix, ed_pk =
// the public key encoding.
// ct-entry
// ct-public: sk
@span(sk, 32)
fn ed_expand(sk: u64) -> u64 {
    // ct-trusted: builds the public base-point tables
    ed_setup();
    sha512_mem(sk, 32);
    ct_ed_expand();
    ct_ed_smul_base();
    ct_ed_encode(ED_PQ);
    let i = 0;
    while i < 32 fuel 32 {
        ed_pk[i] = ed_out[i];
        i = i + 1;
    }
    return 0;
}

@total fn ct_ed_expand() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        ed_ab[i] = s5out[i];
        ed_pf[i] = s5out[32 + i];
        i = i + 1;
    }
    ed_ab[0] = ed_ab[0] & 248;
    ed_ab[31] = (ed_ab[31] & 127) | 64;
    i = 0;
    while i < 32 fuel 32 {
        ed_sb[i] = ed_ab[i];
        i = i + 1;
    }
    return 0;
}

// ct-public-out: out
// ct-secret: sk
// ct-entry
// ct-public: sk out
@span(sk, 32, out, 32)
fn ed25519_pubkey(sk: u64, out: u64) -> u64 {
    ed_expand(sk);
    let i = 0;
    while i < 32 fuel 32 {
        store8(out + i, ed_pk[i]);
        i = i + 1;
    }
    return 0;
}

// r = H(prefix || M) mod l into ed_rb and ed_sb.
fn ct_ed_take_r() -> u64 {
    ct_ed_sc_hash();
    let i = 0;
    while i < 32 fuel 32 {
        ed_rb[i] = edsc_out[i];
        ed_sb[i] = edsc_out[i];
        i = i + 1;
    }
    return 0;
}

// ct-entry
// ct-public: sk on ns nslen msg n out
@span(sk, 32, ns, nslen, msg, n, out, 64) @pre(nslen <= 1099511627776 && n <= 1099511627776)
fn ed_sign_core(sk: u64, on: u64, ns: u64, nslen: u64, msg: u64, n: u64, out: u64) -> u64 {
    ed_expand(sk);
    sha512_init();
    ed_hash_buf32(2);
    ed_hash_msg(on, ns, nslen, msg, n);
    sha512_final();
    ct_ed_take_r();
    ct_ed_smul_base();
    ct_ed_encode(ED_PQ);
    let i = 0;
    while i < 32 fuel 32 {
        ed_rr[i] = ed_out[i];
        i = i + 1;
    }
    sha512_init();
    ed_hash_buf32(0);
    ed_hash_buf32(1);
    ed_hash_msg(on, ns, nslen, msg, n);
    sha512_final();
    ct_ed_sc_hash();
    i = 0;
    while i < 32 fuel 32 {
        ed_kb[i] = edsc_out[i];
        i = i + 1;
    }
    ct_ed_sc_muladd();
    i = 0;
    while i < 32 fuel 32 {
        store8(out + i, ed_rr[i]);
        store8(out + 32 + i, edsc_out[i]);
        i = i + 1;
    }
    return 0;
}

// ct-public-out: out
// ct-secret: sk
// ct-entry
// ct-public: sk msg n out
@span(sk, 32, msg, n, out, 64) @pre(n <= 1099511627776)
fn ed25519_sign(sk: u64, msg: u64, n: u64, out: u64) -> u64 {
    return ed_sign_core(sk, 0, msg, 0, msg, n, out);
}

// ct-public-out: out
// ct-secret: sk
// ct-entry
// ct-public: sk ns nslen msg n out
@span(sk, 32, ns, nslen, msg, n, out, 64) @pre(nslen <= 1099511627776 && n <= 1099511627776)
fn ed25519_sign_ns(sk: u64, ns: u64, nslen: u64, msg: u64, n: u64, out: u64) -> u64 {
    ed_sign_core(sk, 1, ns, nslen, msg, n, out);
    return 0;
}

// Decodes the 32 bytes at arena address a into point slot pt the way dalek
// does (see the header); 1 on success, 0 when y has no x. Public data.
// ct-public-fn: decodes a public point (a key or R) into the field slots signing shares
@span(a, 32)
fn ed_decode(pt: u64, a: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        ed_in[i] = load8(a + i);
        i = i + 1;
    }
    let sign = ed_in[31] >> 7;
    let t = ED_TE;
    ct_ed_unpack(pt + 1);
    ct_ed_sqr(t, pt + 1);
    ct_ed_sub(t + 1, t, ED_ONE);
    ct_ed_mul(t + 2, t, ED_D);
    ct_ed_add(t + 2, t + 2, ED_ONE);
    ct_ed_sqr(t + 3, t + 2);
    ct_ed_mul(t + 3, t + 3, t + 2);
    ct_ed_sqr(t + 4, t + 3);
    ct_ed_mul(t + 4, t + 4, t + 2);
    ct_ed_mul(t + 4, t + 4, t + 1);
    ct_ed_pow22523(t + 5, t + 4);
    ct_ed_mul(t + 5, t + 5, t + 3);
    ct_ed_mul(pt, t + 5, t + 1);
    ct_ed_sqr(t + 6, pt);
    ct_ed_mul(t + 6, t + 6, t + 2);
    ct_ed_sub(t + 7, t + 6, t + 1);
    if ct_ed_iszero(t + 7) == 0 {
        ct_ed_add(t + 7, t + 6, t + 1);
        if ct_ed_iszero(t + 7) == 0 {
            return 0;
        }
        ct_ed_mul(pt, pt, ED_SQM1);
    }
    ct_ed_freeze(pt);
    if (edf[pt * 10] & 1) != sign {
        ct_ed_sub(pt, ED_ZERO, pt);
    }
    ct_ed_copy(pt + 2, ED_ONE);
    ct_ed_mul(pt + 3, pt, pt + 1);
    return 1;
}

// ct-public-fn: checks a signature on public inputs in the field slots signing shares
@span(pk, 32, ns, nslen, msg, n, sig, 64) @pre(nslen <= 1099511627776 && n <= 1099511627776)
fn ed_verify_core(pk: u64, on: u64, ns: u64, nslen: u64, msg: u64, n: u64, sig: u64) -> u64 {
    ed_setup();
    // s < l, compared from the top byte: the first byte that differs.
    let t = 0;
    let lt = 0;
    let done = 0;
    while t < 32 fuel 32 {
        let j = 31 - t;
        let sb = load8(sig + 32 + j);
        if done == 0 && sb != edlb[j] {
            lt = sb < edlb[j];
            done = 1;
        }
        t = t + 1;
    }
    if lt == 0 {
        return 2;
    }
    if ed_decode(ED_PA, pk) == 0 {
        return 2;
    }
    if ed_decode(ED_PR, sig) == 0 {
        return 2;
    }
    let i = 0;
    while i < 32 fuel 32 {
        ed_rr[i] = load8(sig + i);
        ed_pk[i] = load8(pk + i);
        ed_sb[i] = load8(sig + 32 + i);
        i = i + 1;
    }
    sha512_init();
    ed_hash_buf32(0);
    ed_hash_buf32(1);
    ed_hash_msg(on, ns, nslen, msg, n);
    sha512_final();
    ct_ed_sc_hash();
    // Q = [s]B + [k](-A), joint double-and-add (public data).
    ct_ed_pneg(ED_PNA, ED_PA);
    ct_ed_padd(ED_PBA, ED_PB, ED_PNA);
    ct_ed_pid(ED_PQ);
    let b = 256;
    while b > 0 fuel 256 {
        b = b - 1;
        ct_ed_pdbl(ED_PQ, ED_PQ);
        let bs = (ed_sb[b / 8] >> (b % 8)) & 1;
        let bk = (edsc_out[b / 8] >> (b % 8)) & 1;
        if bs != 0 && bk != 0 {
            ct_ed_padd(ED_PQ, ED_PQ, ED_PBA);
        } else if bs != 0 {
            ct_ed_padd(ED_PQ, ED_PQ, ED_PB);
        } else if bk != 0 {
            ct_ed_padd(ED_PQ, ED_PQ, ED_PNA);
        }
    }
    // [8](R - Q) must be the identity: X = 0 and Y = Z.
    ct_ed_pneg(ED_PS, ED_PQ);
    ct_ed_padd(ED_PS, ED_PR, ED_PS);
    ct_ed_pdbl(ED_PS, ED_PS);
    ct_ed_pdbl(ED_PS, ED_PS);
    ct_ed_pdbl(ED_PS, ED_PS);
    ct_ed_sub(ED_TE, ED_PS + 1, ED_PS + 2);
    if ct_ed_iszero(ED_PS) == 1 && ct_ed_iszero(ED_TE) == 1 {
        return 0;
    }
    return 2;
}

@span(pk, 32, msg, n, sig, 64) @pre(n <= 1099511627776)
fn ed25519_verify(pk: u64, msg: u64, n: u64, sig: u64) -> u64 {
    return ed_verify_core(pk, 0, msg, 0, msg, n, sig);
}

@span(pk, 32, ns, nslen, msg, n, sig, 64) @pre(nslen <= 1099511627776 && n <= 1099511627776)
fn ed25519_verify_ns(pk: u64, ns: u64, nslen: u64, msg: u64, n: u64, sig: u64) -> u64 {
    return ed_verify_core(pk, 1, ns, nslen, msg, n, sig);
}
