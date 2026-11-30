// P-256 (secp256r1) ECDSA verification in tl0, as Tempo verifies P256 and
// WebAuthn transaction signatures (crates/primitives/src/transaction/
// tt_signature.rs verify_p256_signature_internal: low-s, then aws-lc
// ECDSA_P256_SHA256_FIXED over an already-computed 32-byte digest) and as
// the RIP-7212 P256VERIFY precompile checks (r, s in [1, n-1], public key
// coordinates < p and on the curve; the point at infinity cannot be encoded).
//
// Hooks (arena addresses of big-endian 32-byte values):
//   p256_verify(hash32, r32, s32, x32, y32): Tempo's rule (s <= n/2 first);
//     returns 0 valid, 2 invalid.
//   p256_verify_precompile(in_addr, n, out_addr): EIP-7951 P256VERIFY (the
//     0x100 precompile, RIP-7212 interface): exactly 160 bytes hash || r ||
//     s || qx || qy; r, s in [1, n-1], qx, qy < p, (qx, qy) on the curve (so
//     not (0, 0), the infinity encoding); no low-s rule; R' = u1 G + u2 Q
//     must not be infinity and x(R') == r (mod n). On success writes the
//     32-byte word 1 at out_addr and returns 32; otherwise writes nothing
//     and returns 0 (empty output). Gas and address gating are the caller's.
//
// Inputs are parsed into p2f slots (eight 32-bit limbs, little-endian) where
// the range checks and e mod n run. Everything else is the 64-bit engine
// (p6v, p6n; the compiler's wmul, mulhi, adc, sbb, carry intrinsics): the
// field in Montgomery form (p = -1 mod 2^64, so each reduction digit is the
// low word), s^-1 mod n as a Montgomery power with a carry-word reduction,
// and u1 G + u2 Q in one pass of <= 257 doublings over two wNAF streams:
// window 8 over a constant affine table of odd multiples of G (built once by
// p6_init; mixed additions) and window 5 over a per-call Jacobian table Q,
// 3Q, ..., 15Q. The doubling (dbl-2001-b with Z3 = 2YZ) is one straight-line
// function with the field elements in locals. x(R) == r (mod n) is checked
// without inverting Z. Everything here works on public data, so it branches;
// only the field layer is ct_ (and ctlint-clean).
//
// A public key seen twice gets comb tables (see p6_cache_find), and its
// later verifications need ~64 doublings instead of ~256.
//
// Speed (process CPU time, tests/crypto/p256/run.sh bench, same loaded
// host and session): ~2900 verifies/s with the radix-2^26 point functions
// this replaced; ~3500/s with the 64-bit engine for distinct keys, ~7000/s
// for cached keys. A distinct-key verify is ~0.29 ms: u1 G + u2 Q ~0.26 ms
// (256 doublings at ~0.62 us, ~28 mixed and ~43 Jacobian additions), s^-1
// ~0.02 ms.

// Names are prefixed p2_ / P2_ / p6_ / P6_ so the file concatenates with
// rt.tl, sha256.tl, secp256k1.tl and the node.

const P2_M32 = 4294967295;
const P2_LIMBS = 4096;
const P2_NS = P2_LIMBS / 8;   // p2f slots

// Constant slots.
const P2_P = 0;
const P2_N = 1;
const P2_ZERO = 2;
const P2_NH = 10;     // floor(n / 2)
const P2_NM2 = 11;    // n - 2
const P2_PMN = 12;    // p - n

// Verification slots.
const P2_E = 16;
const P2_R = 17;
const P2_S = 18;
const P2_X = 19;
const P2_Y = 20;
const P2_U1 = 22;
const P2_U2 = 23;
const P2_T3 = 26;

@range(P2_M32) var p2f: [u64; P2_LIMBS];
@range(1023) var p2_naf: [u64; 528];
var p2_ready: u64;
var p2_nver: u64;

@pre(d < P2_NS && l0 <= P2_M32 && l1 <= P2_M32 && l2 <= P2_M32 && l3 <= P2_M32 && l4 <= P2_M32 && l5 <= P2_M32 && l6 <= P2_M32 && l7 <= P2_M32)
fn p2_set(d: u64, l0: u64, l1: u64, l2: u64, l3: u64, l4: u64, l5: u64, l6: u64, l7: u64) -> u64 {
    p2f[d * 8] = l0;
    p2f[d * 8 + 1] = l1;
    p2f[d * 8 + 2] = l2;
    p2f[d * 8 + 3] = l3;
    p2f[d * 8 + 4] = l4;
    p2f[d * 8 + 5] = l5;
    p2f[d * 8 + 6] = l6;
    p2f[d * 8 + 7] = l7;
    return 0;
}

fn p2_init() -> u64 {
    if p2_ready == 1 {
        return 0;
    }
    p2_set(P2_P, P2_M32, P2_M32, P2_M32, 0, 0, 0, 1, P2_M32);
    p2_set(P2_N, 0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, P2_M32, P2_M32, 0, P2_M32);
    p2_set(P2_ZERO, 0, 0, 0, 0, 0, 0, 0, 0);
    p2_set(P2_NH, 0x7e3192a8, 0x79dce561, 0xd38bcf42, 0xde737d56, P2_M32, 0x7fffffff, 0x80000000, 0x7fffffff);
    p2_set(P2_NM2, 0xfc63254f, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, P2_M32, P2_M32, 0, P2_M32);
    p2_set(P2_PMN, 0x039cdaae, 0x0c46353d, 0x58e8617b, 0x43190553, 0, 0, 0, 0);
    p6_init();
    p2_ready = 1;
    return 0;
}

// ---- limb helpers ----

@pre(a < P2_NS)
fn p2_iszero(a: u64) -> u64 {
    if (p2f[a * 8 + 0] | p2f[a * 8 + 1] | p2f[a * 8 + 2] | p2f[a * 8 + 3] | p2f[a * 8 + 4] | p2f[a * 8 + 5] | p2f[a * 8 + 6] | p2f[a * 8 + 7]) == 0 {
        return 1;
    }
    return 0;
}

// 1 if a < b as 256-bit integers.
@pre(a < P2_NS && b < P2_NS)
fn p2_lt(a: u64, b: u64) -> u64 {
    let i = 8;
    while i > 0 fuel 8 {
        i = i - 1;
        let x = p2f[a * 8 + i];
        let y = p2f[b * 8 + i];
        if x < y {
            return 1;
        }
        if x > y {
            return 0;
        }
    }
    return 0;
}

// d = a + b mod m (a, b < m).
@pre(d < P2_NS && a < P2_NS && b < P2_NS && m < P2_NS)
fn p2_add(d: u64, a: u64, b: u64, m: u64) -> u64 {
    let a0 = p2f[a * 8 + 0];
    let a1 = p2f[a * 8 + 1];
    let a2 = p2f[a * 8 + 2];
    let a3 = p2f[a * 8 + 3];
    let a4 = p2f[a * 8 + 4];
    let a5 = p2f[a * 8 + 5];
    let a6 = p2f[a * 8 + 6];
    let a7 = p2f[a * 8 + 7];
    let b0 = p2f[b * 8 + 0];
    let b1 = p2f[b * 8 + 1];
    let b2 = p2f[b * 8 + 2];
    let b3 = p2f[b * 8 + 3];
    let b4 = p2f[b * 8 + 4];
    let b5 = p2f[b * 8 + 5];
    let b6 = p2f[b * 8 + 6];
    let b7 = p2f[b * 8 + 7];
    let m0 = p2f[m * 8 + 0];
    let m1 = p2f[m * 8 + 1];
    let m2 = p2f[m * 8 + 2];
    let m3 = p2f[m * 8 + 3];
    let m4 = p2f[m * 8 + 4];
    let m5 = p2f[m * 8 + 5];
    let m6 = p2f[m * 8 + 6];
    let m7 = p2f[m * 8 + 7];
    let v = a0 + b0;
    let s0 = v & P2_M32;
    v = a1 + b1 + (v >> 32);
    let s1 = v & P2_M32;
    v = a2 + b2 + (v >> 32);
    let s2 = v & P2_M32;
    v = a3 + b3 + (v >> 32);
    let s3 = v & P2_M32;
    v = a4 + b4 + (v >> 32);
    let s4 = v & P2_M32;
    v = a5 + b5 + (v >> 32);
    let s5 = v & P2_M32;
    v = a6 + b6 + (v >> 32);
    let s6 = v & P2_M32;
    v = a7 + b7 + (v >> 32);
    let s7 = v & P2_M32;
    let hi = v >> 32;
    let w = 0;
    let r0 = wsub(wsub(s0, m0), w);
    w = r0 >> 63;
    let r1 = wsub(wsub(s1, m1), w);
    w = r1 >> 63;
    let r2 = wsub(wsub(s2, m2), w);
    w = r2 >> 63;
    let r3 = wsub(wsub(s3, m3), w);
    w = r3 >> 63;
    let r4 = wsub(wsub(s4, m4), w);
    w = r4 >> 63;
    let r5 = wsub(wsub(s5, m5), w);
    w = r5 >> 63;
    let r6 = wsub(wsub(s6, m6), w);
    w = r6 >> 63;
    let r7 = wsub(wsub(s7, m7), w);
    w = r7 >> 63;
    if hi == 1 || w == 0 {
        p2f[d * 8 + 0] = r0 & P2_M32;
        p2f[d * 8 + 1] = r1 & P2_M32;
        p2f[d * 8 + 2] = r2 & P2_M32;
        p2f[d * 8 + 3] = r3 & P2_M32;
        p2f[d * 8 + 4] = r4 & P2_M32;
        p2f[d * 8 + 5] = r5 & P2_M32;
        p2f[d * 8 + 6] = r6 & P2_M32;
        p2f[d * 8 + 7] = r7 & P2_M32;
        return 0;
    }
    p2f[d * 8 + 0] = s0;
    p2f[d * 8 + 1] = s1;
    p2f[d * 8 + 2] = s2;
    p2f[d * 8 + 3] = s3;
    p2f[d * 8 + 4] = s4;
    p2f[d * 8 + 5] = s5;
    p2f[d * 8 + 6] = s6;
    p2f[d * 8 + 7] = s7;
    return 0;
}


// d = a - b mod m (a, b < m).
@pre(d < P2_NS && a < P2_NS && b < P2_NS && m < P2_NS)
fn p2_sub(d: u64, a: u64, b: u64, m: u64) -> u64 {
    let a0 = p2f[a * 8 + 0];
    let a1 = p2f[a * 8 + 1];
    let a2 = p2f[a * 8 + 2];
    let a3 = p2f[a * 8 + 3];
    let a4 = p2f[a * 8 + 4];
    let a5 = p2f[a * 8 + 5];
    let a6 = p2f[a * 8 + 6];
    let a7 = p2f[a * 8 + 7];
    let b0 = p2f[b * 8 + 0];
    let b1 = p2f[b * 8 + 1];
    let b2 = p2f[b * 8 + 2];
    let b3 = p2f[b * 8 + 3];
    let b4 = p2f[b * 8 + 4];
    let b5 = p2f[b * 8 + 5];
    let b6 = p2f[b * 8 + 6];
    let b7 = p2f[b * 8 + 7];
    let w = 0;
    let t0 = wsub(wsub(a0, b0), w);
    w = t0 >> 63;
    let t1 = wsub(wsub(a1, b1), w);
    w = t1 >> 63;
    let t2 = wsub(wsub(a2, b2), w);
    w = t2 >> 63;
    let t3 = wsub(wsub(a3, b3), w);
    w = t3 >> 63;
    let t4 = wsub(wsub(a4, b4), w);
    w = t4 >> 63;
    let t5 = wsub(wsub(a5, b5), w);
    w = t5 >> 63;
    let t6 = wsub(wsub(a6, b6), w);
    w = t6 >> 63;
    let t7 = wsub(wsub(a7, b7), w);
    w = t7 >> 63;
    if w == 0 {
        p2f[d * 8 + 0] = t0 & P2_M32;
        p2f[d * 8 + 1] = t1 & P2_M32;
        p2f[d * 8 + 2] = t2 & P2_M32;
        p2f[d * 8 + 3] = t3 & P2_M32;
        p2f[d * 8 + 4] = t4 & P2_M32;
        p2f[d * 8 + 5] = t5 & P2_M32;
        p2f[d * 8 + 6] = t6 & P2_M32;
        p2f[d * 8 + 7] = t7 & P2_M32;
        return 0;
    }
    let m0 = p2f[m * 8 + 0];
    let m1 = p2f[m * 8 + 1];
    let m2 = p2f[m * 8 + 2];
    let m3 = p2f[m * 8 + 3];
    let m4 = p2f[m * 8 + 4];
    let m5 = p2f[m * 8 + 5];
    let m6 = p2f[m * 8 + 6];
    let m7 = p2f[m * 8 + 7];
    let v = (t0 & P2_M32) + m0;
    p2f[d * 8] = v & P2_M32;
    v = (t1 & P2_M32) + m1 + (v >> 32);
    p2f[d * 8 + 1] = v & P2_M32;
    v = (t2 & P2_M32) + m2 + (v >> 32);
    p2f[d * 8 + 2] = v & P2_M32;
    v = (t3 & P2_M32) + m3 + (v >> 32);
    p2f[d * 8 + 3] = v & P2_M32;
    v = (t4 & P2_M32) + m4 + (v >> 32);
    p2f[d * 8 + 4] = v & P2_M32;
    v = (t5 & P2_M32) + m5 + (v >> 32);
    p2f[d * 8 + 5] = v & P2_M32;
    v = (t6 & P2_M32) + m6 + (v >> 32);
    p2f[d * 8 + 6] = v & P2_M32;
    v = (t7 & P2_M32) + m7 + (v >> 32);
    p2f[d * 8 + 7] = v & P2_M32;
    return 0;
}


// ---- 64-bit limb verification engine ----
//
// u1 G + u2 Q on four 64-bit limbs (the compiler's wmul, mulhi, adc, sbb,
// carry intrinsics): an element is a slot of p6v, limb i at p6v[s * 4 + i],
// least significant first, fully reduced, in Montgomery form (a 2^256 mod
// p; p = -1 mod 2^64, so each reduction digit is the low word). The field
// layer (ct_p6_*) is constant time and passes ctlint; the point layer and
// the main loop work on public data and branch. Tables hold what a wNAF
// addition needs so no addition copies first: per odd multiple of G
// (affine, built once by p6_init) x, y, -y; per odd multiple of Q
// (Jacobian, per call) X, Y, -Y, Z.

const P6_P0 = 18446744073709551615;
const P6_P1 = 4294967295;
const P6_P3 = 18446744069414584321;
const P6_ZERO = 0;
const P6_ONE = 1;     // 2^256 mod p (1 in Montgomery form)
const P6_B = 2;       // b, Montgomery
const P6_R2 = 3;      // 2^512 mod p
const P6_ONEL = 4;    // 1 (plain), to leave Montgomery form
const P6_T = 8;       // point temporaries, 8..31
const P6_V = 32;      // verification locals, 32..55
const P6_ACC = 56;    // accumulator X, Y, Z
const P6_QP = 60;     // Q: x, y, 1
const P6_QD = 64;     // 2Q, and 2G while p6_init builds the G table
const P6_QTAB = 68;   // (2j + 1) Q at P6_QTAB + 4 j: X, Y, -Y, Z (j < 8)
const P6_GTAB = 128;  // (2j + 1) G at P6_GTAB + 3 j: x, y, -y (j < 2^(P2_GWIN - 2))
const P6_GZ = 320;   // p6_init: Z of (2j + 1) G
const P6_GP = 384;   // p6_init: prefix products of those Z
const P2_GWIN = 8;

const P6_NS = 2768;   // p6v slots (11072 words)
var p6v: [u64; 11072];  // slots 448..451 are free for drivers
var p6_ready: u64;
var p6_inf: u64;

// d = a * b * 2^-256 mod p (a, b < p; d may alias a or b).
// ct-public: d a b
@pre(d < P6_NS && a < P6_NS && b < P6_NS)
fn ct_p6_mul(d: u64, a: u64, b: u64) -> u64 {
    let a0 = p6v[a * 4 + 0];
    let a1 = p6v[a * 4 + 1];
    let a2 = p6v[a * 4 + 2];
    let a3 = p6v[a * 4 + 3];
    let b0 = p6v[b * 4 + 0];
    let b1 = p6v[b * 4 + 1];
    let b2 = p6v[b * 4 + 2];
    let b3 = p6v[b * 4 + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = wmul(a0, b0);
    let hi = mulhi(a0, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r0 = c0;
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
    let r1 = c0;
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
    let r2 = c0;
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
    let r3 = c0;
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
    let r4 = c0;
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
    let r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a3, b3);
    hi = mulhi(a3, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r7 = c0;
    let k = 0;
    let m = r0;
    let l1 = wmul(m, P6_P1);
    let h1 = mulhi(m, P6_P1);
    let l3 = wmul(m, P6_P3);
    let h3 = mulhi(m, P6_P3);
    let w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    let t0 = sbb(r4, P6_P0, 0);
    let t1 = sbb(r5, P6_P1, carry());
    let t2 = sbb(r6, 0, carry());
    let t3 = sbb(r7, P6_P3, carry());
    let t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    let n = not(m);
    p6v[d * 4 + 0] = (r4 & m) | (t0 & n);
    p6v[d * 4 + 1] = (r5 & m) | (t1 & n);
    p6v[d * 4 + 2] = (r6 & m) | (t2 & n);
    p6v[d * 4 + 3] = (r7 & m) | (t3 & n);
    return 0;
}

// d = a^2 * 2^-256 mod p (a < p).
// ct-public: d a
@pre(d < P6_NS && a < P6_NS)
fn ct_p6_sqr(d: u64, a: u64) -> u64 {
    let a0 = p6v[a * 4 + 0];
    let a1 = p6v[a * 4 + 1];
    let a2 = p6v[a * 4 + 2];
    let a3 = p6v[a * 4 + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = wmul(a0, a1);
    let hi = mulhi(a0, a1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, a2);
    hi = mulhi(a0, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, a3);
    hi = mulhi(a0, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, a2);
    hi = mulhi(a1, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a1, a3);
    hi = mulhi(a1, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a2, a3);
    hi = mulhi(a2, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r6 = c0;
    let r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(a0, a0);
    hi = mulhi(a0, a0);
    let r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(a1, a1);
    hi = mulhi(a1, a1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(a2, a2);
    hi = mulhi(a2, a2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(a3, a3);
    hi = mulhi(a3, a3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    let k = 0;
    let m = r0;
    let l1 = wmul(m, P6_P1);
    let h1 = mulhi(m, P6_P1);
    let l3 = wmul(m, P6_P3);
    let h3 = mulhi(m, P6_P3);
    let w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    let t0 = sbb(r4, P6_P0, 0);
    let t1 = sbb(r5, P6_P1, carry());
    let t2 = sbb(r6, 0, carry());
    let t3 = sbb(r7, P6_P3, carry());
    let t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    let n = not(m);
    p6v[d * 4 + 0] = (r4 & m) | (t0 & n);
    p6v[d * 4 + 1] = (r5 & m) | (t1 & n);
    p6v[d * 4 + 2] = (r6 & m) | (t2 & n);
    p6v[d * 4 + 3] = (r7 & m) | (t3 & n);
    return 0;
}

// d = a + b mod p (a, b < p).
// ct-public: d a b
@pre(d < P6_NS && a < P6_NS && b < P6_NS)
fn ct_p6_add(d: u64, a: u64, b: u64) -> u64 {
    let a0 = p6v[a * 4 + 0];
    let a1 = p6v[a * 4 + 1];
    let a2 = p6v[a * 4 + 2];
    let a3 = p6v[a * 4 + 3];
    let b0 = p6v[b * 4 + 0];
    let b1 = p6v[b * 4 + 1];
    let b2 = p6v[b * 4 + 2];
    let b3 = p6v[b * 4 + 3];
    let s0 = adc(a0, b0, 0);
    let s1 = adc(a1, b1, carry());
    let s2 = adc(a2, b2, carry());
    let s3 = adc(a3, b3, carry());
    let s4 = carry();
    let t0 = sbb(s0, P6_P0, 0);
    let t1 = sbb(s1, P6_P1, carry());
    let t2 = sbb(s2, 0, carry());
    let t3 = sbb(s3, P6_P3, carry());
    let t4 = sbb(s4, 0, carry());
    let m = wsub(0, carry());
    let n = not(m);
    p6v[d * 4 + 0] = (s0 & m) | (t0 & n);
    p6v[d * 4 + 1] = (s1 & m) | (t1 & n);
    p6v[d * 4 + 2] = (s2 & m) | (t2 & n);
    p6v[d * 4 + 3] = (s3 & m) | (t3 & n);
    return 0;
}

// d = a - b mod p (a, b < p).
// ct-public: d a b
@pre(d < P6_NS && a < P6_NS && b < P6_NS)
fn ct_p6_sub(d: u64, a: u64, b: u64) -> u64 {
    let a0 = p6v[a * 4 + 0];
    let a1 = p6v[a * 4 + 1];
    let a2 = p6v[a * 4 + 2];
    let a3 = p6v[a * 4 + 3];
    let b0 = p6v[b * 4 + 0];
    let b1 = p6v[b * 4 + 1];
    let b2 = p6v[b * 4 + 2];
    let b3 = p6v[b * 4 + 3];
    let s0 = sbb(a0, b0, 0);
    let s1 = sbb(a1, b1, carry());
    let s2 = sbb(a2, b2, carry());
    let s3 = sbb(a3, b3, carry());
    let m = wsub(0, carry());
    let k0 = m & P6_P0;
    let k1 = m & P6_P1;
    let k3 = m & P6_P3;
    s0 = adc(s0, k0, 0);
    s1 = adc(s1, k1, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, k3, carry());
    p6v[d * 4 + 0] = s0;
    p6v[d * 4 + 1] = s1;
    p6v[d * 4 + 2] = s2;
    p6v[d * 4 + 3] = s3;
    return 0;
}

// d = a.
// ct-public: d a
@pre(d < P6_NS && a < P6_NS)
fn ct_p6_copy(d: u64, a: u64) -> u64 {
    let a0 = p6v[a * 4 + 0];
    let a1 = p6v[a * 4 + 1];
    let a2 = p6v[a * 4 + 2];
    let a3 = p6v[a * 4 + 3];
    p6v[d * 4 + 0] = a0;
    p6v[d * 4 + 1] = a1;
    p6v[d * 4 + 2] = a2;
    p6v[d * 4 + 3] = a3;
    return 0;
}

// d = -a mod p.
// ct-public: d a
@pre(d < P6_NS && a < P6_NS)
fn ct_p6_neg(d: u64, a: u64) -> u64 {
    ct_p6_sub(d, P6_ZERO, a);
    return 0;
}

// p6 slot d = p2f slot s, into Montgomery form.
fn p6_from32(d: u64, s: u64) -> u64 {
    p6v[d * 4 + 0] = p2f[s * 8 + 0] | (p2f[s * 8 + 1] << 32);
    p6v[d * 4 + 1] = p2f[s * 8 + 2] | (p2f[s * 8 + 3] << 32);
    p6v[d * 4 + 2] = p2f[s * 8 + 4] | (p2f[s * 8 + 5] << 32);
    p6v[d * 4 + 3] = p2f[s * 8 + 6] | (p2f[s * 8 + 7] << 32);
    ct_p6_mul(d, d, P6_R2);
    return 0;
}

fn p6_iszero(a: u64) -> u64 {
    return (p6v[a * 4] | p6v[a * 4 + 1] | p6v[a * 4 + 2] | p6v[a * 4 + 3]) == 0;
}

fn p6_eq(a: u64, b: u64) -> u64 {
    return ((p6v[a * 4] ^ p6v[b * 4]) | (p6v[a * 4 + 1] ^ p6v[b * 4 + 1]) | (p6v[a * 4 + 2] ^ p6v[b * 4 + 2]) | (p6v[a * 4 + 3] ^ p6v[b * 4 + 3])) == 0;
}

fn p6_set(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {
    p6v[d * 4] = l0;
    p6v[d * 4 + 1] = l1;
    p6v[d * 4 + 2] = l2;
    p6v[d * 4 + 3] = l3;
    return 0;
}

// d = a^(2^n) (Montgomery), n public.
// ct-public: d a n
fn ct_p6_sqn(d: u64, a: u64, n: u64) -> u64 {
    ct_p6_sqr(d, a);
    let i = 1;
    while i < n fuel 256 {
        ct_p6_sqr(d, d);
        i = i + 1;
    }
    return 0;
}

// d = 1/a (Montgomery in and out; 0 for a = 0): a^(p-2), p - 2 =
// 2^256 - 2^224 + 2^192 + 2^96 - 3, with the chain x_k = a^(2^k - 1).
// a must not be one of the chain slots P6_V + 16 .. P6_V + 21.
// ct-public: d a
fn ct_p6_inv(d: u64, a: u64) -> u64 {
    let x2 = P6_V + 16;
    let x3 = P6_V + 17;
    let x6 = P6_V + 18;
    let x12 = P6_V + 19;
    let x15 = P6_V + 20;
    let x30 = P6_V + 21;
    let x32 = P6_V + 22;
    let t = P6_V + 23;
    ct_p6_sqr(x2, a);
    ct_p6_mul(x2, x2, a);
    ct_p6_sqr(x3, x2);
    ct_p6_mul(x3, x3, a);
    ct_p6_sqn(x6, x3, 3);
    ct_p6_mul(x6, x6, x3);
    ct_p6_sqn(x12, x6, 6);
    ct_p6_mul(x12, x12, x6);
    ct_p6_sqn(x15, x12, 3);
    ct_p6_mul(x15, x15, x3);
    ct_p6_sqn(x30, x15, 15);
    ct_p6_mul(x30, x30, x15);
    ct_p6_sqn(x32, x30, 2);
    ct_p6_mul(x32, x32, x2);
    // 2^32 - 1, then (2^32 - 1) 2^32 + 1 -> 2^64 - 2^32 + 1
    ct_p6_sqn(t, x32, 32);
    ct_p6_mul(t, t, a);
    // shift by 128, multiply by x32: exponent bits 2^192 ... up to 2^96 part
    ct_p6_sqn(t, t, 128);
    ct_p6_mul(t, t, x32);
    ct_p6_sqn(t, t, 32);
    ct_p6_mul(t, t, x32);
    ct_p6_sqn(t, t, 30);
    ct_p6_mul(t, t, x30);
    ct_p6_sqn(t, t, 2);
    ct_p6_mul(d, t, a);
    return 0;
}

// Constants and the affine G table (odd multiples of G), once.
fn p6_init() -> u64 {
    if p6_ready == 1 {
        return 0;
    }
    p6_set(P6_ZERO, 0, 0, 0, 0);
    p6_set(P6_ONE, 1, 18446744069414584320, 18446744073709551615, 4294967294);
    p6_set(P6_B, 15608596021259845087, 12461466548982526096, 16546823903870267094, 15866188208926050356);
    p6_set(P6_R2, 3, 18446744056529682431, 18446744073709551614, 21474836477);
    p6_set(P6_ONEL, 1, 0, 0, 0);
    p6_set(P6_GTAB, 8784043285714375740, 8483257759279461889, 8789745728267363600, 1770019616739251654);
    p6_set(P6_GTAB + 1, 15992936863339206154, 10037038012062884956, 15197544864945402661, 9615747158586711429);
    ct_p6_neg(P6_GTAB + 2, P6_GTAB + 1);
    ct_p6_copy(P6_ACC, P6_GTAB);
    ct_p6_copy(P6_ACC + 1, P6_GTAB + 1);
    ct_p6_copy(P6_ACC + 2, P6_ONE);
    p6_dbl(P6_QD, P6_ACC);
    p6_inf = 0;
    // (2j + 1) G in Jacobian form (X, Y in the entry, Z in P6_GZ + j), then
    // one inversion for all: Montgomery's trick over the prefix products
    // P6_GP + j = Z_1 ... Z_j.
    let j = 1;
    while j < 64 fuel 63 {
        p6_jadd(P6_QD, P6_QD + 1, P6_QD + 2);
        let e = P6_GTAB + 3 * j;
        ct_p6_copy(e, P6_ACC);
        ct_p6_copy(e + 1, P6_ACC + 1);
        ct_p6_copy(P6_GZ + j, P6_ACC + 2);
        if j == 1 {
            ct_p6_copy(P6_GP + 1, P6_ACC + 2);
        } else {
            ct_p6_mul(P6_GP + j, P6_GP + j - 1, P6_ACC + 2);
        }
        j = j + 1;
    }
    let inv = P6_V;
    let zi = P6_V + 1;
    let zi2 = P6_V + 2;
    ct_p6_inv(inv, P6_GP + 63);
    j = 63;
    while j > 0 fuel 63 {
        let e = P6_GTAB + 3 * j;
        if j == 1 {
            ct_p6_copy(zi, inv);
        } else {
            ct_p6_mul(zi, inv, P6_GP + j - 1);
            ct_p6_mul(inv, inv, P6_GZ + j);
        }
        ct_p6_sqr(zi2, zi);
        ct_p6_mul(e, e, zi2);
        ct_p6_mul(zi2, zi2, zi);
        ct_p6_mul(e + 1, e + 1, zi2);
        ct_p6_neg(e + 2, e + 1);
        j = j - 1;
    }
    p6_ready = 1;
    return 0;
}

// q = 2p (dbl-2001-b for a = -3 with Z3 = 2 Y Z, 4M + 4S), straight-line
// with the field elements in locals; q may be p. Infinity (Z = 0) stays
// infinity, and P-256 (odd order) has no point with Y = 0.
fn p6_dbl(q: u64, p: u64) -> u64 {
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = 0;
    let hi = 0;
    let r0 = 0;
    let r1 = 0;
    let r2 = 0;
    let r3 = 0;
    let r4 = 0;
    let r5 = 0;
    let r6 = 0;
    let r7 = 0;
    let k = 0;
    let m = 0;
    let l1 = 0;
    let h1 = 0;
    let l3 = 0;
    let h3 = 0;
    let w1 = 0;
    let t0 = 0;
    let t1 = 0;
    let t2 = 0;
    let t3 = 0;
    let t4 = 0;
    let n = 0;
    let s0 = 0;
    let s1 = 0;
    let s2 = 0;
    let s3 = 0;
    let s4 = 0;
    let k0 = 0;
    let k1 = 0;
    let k3 = 0;
    let X_0 = 0;
    let X_1 = 0;
    let X_2 = 0;
    let X_3 = 0;
    let Y_0 = 0;
    let Y_1 = 0;
    let Y_2 = 0;
    let Y_3 = 0;
    let Z_0 = 0;
    let Z_1 = 0;
    let Z_2 = 0;
    let Z_3 = 0;
    let DL_0 = 0;
    let DL_1 = 0;
    let DL_2 = 0;
    let DL_3 = 0;
    let GM_0 = 0;
    let GM_1 = 0;
    let GM_2 = 0;
    let GM_3 = 0;
    let BT_0 = 0;
    let BT_1 = 0;
    let BT_2 = 0;
    let BT_3 = 0;
    let Z3_0 = 0;
    let Z3_1 = 0;
    let Z3_2 = 0;
    let Z3_3 = 0;
    let T1_0 = 0;
    let T1_1 = 0;
    let T1_2 = 0;
    let T1_3 = 0;
    let T2_0 = 0;
    let T2_1 = 0;
    let T2_2 = 0;
    let T2_3 = 0;
    let AL_0 = 0;
    let AL_1 = 0;
    let AL_2 = 0;
    let AL_3 = 0;
    let X3_0 = 0;
    let X3_1 = 0;
    let X3_2 = 0;
    let X3_3 = 0;
    let Y3_0 = 0;
    let Y3_1 = 0;
    let Y3_2 = 0;
    let Y3_3 = 0;
    let pb = p * 4;
    let qb = q * 4;
    X_0 = p6v[pb + 0];
    X_1 = p6v[pb + 1];
    X_2 = p6v[pb + 2];
    X_3 = p6v[pb + 3];
    Y_0 = p6v[pb + 4];
    Y_1 = p6v[pb + 5];
    Y_2 = p6v[pb + 6];
    Y_3 = p6v[pb + 7];
    Z_0 = p6v[pb + 8];
    Z_1 = p6v[pb + 9];
    Z_2 = p6v[pb + 10];
    Z_3 = p6v[pb + 11];
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(Z_0, Z_1);
    hi = mulhi(Z_0, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Z_0, Z_2);
    hi = mulhi(Z_0, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Z_0, Z_3);
    hi = mulhi(Z_0, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Z_1, Z_2);
    hi = mulhi(Z_1, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Z_1, Z_3);
    hi = mulhi(Z_1, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Z_2, Z_3);
    hi = mulhi(Z_2, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(Z_0, Z_0);
    hi = mulhi(Z_0, Z_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(Z_1, Z_1);
    hi = mulhi(Z_1, Z_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(Z_2, Z_2);
    hi = mulhi(Z_2, Z_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(Z_3, Z_3);
    hi = mulhi(Z_3, Z_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    k = 0;
    m = r0;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    t0 = sbb(r4, P6_P0, 0);
    t1 = sbb(r5, P6_P1, carry());
    t2 = sbb(r6, 0, carry());
    t3 = sbb(r7, P6_P3, carry());
    t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    DL_0 = (r4 & m) | (t0 & n);
    DL_1 = (r5 & m) | (t1 & n);
    DL_2 = (r6 & m) | (t2 & n);
    DL_3 = (r7 & m) | (t3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(Y_0, Y_1);
    hi = mulhi(Y_0, Y_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Y_2);
    hi = mulhi(Y_0, Y_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Y_3);
    hi = mulhi(Y_0, Y_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_1, Y_2);
    hi = mulhi(Y_1, Y_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_1, Y_3);
    hi = mulhi(Y_1, Y_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_2, Y_3);
    hi = mulhi(Y_2, Y_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(Y_0, Y_0);
    hi = mulhi(Y_0, Y_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(Y_1, Y_1);
    hi = mulhi(Y_1, Y_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(Y_2, Y_2);
    hi = mulhi(Y_2, Y_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(Y_3, Y_3);
    hi = mulhi(Y_3, Y_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    k = 0;
    m = r0;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    t0 = sbb(r4, P6_P0, 0);
    t1 = sbb(r5, P6_P1, carry());
    t2 = sbb(r6, 0, carry());
    t3 = sbb(r7, P6_P3, carry());
    t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    GM_0 = (r4 & m) | (t0 & n);
    GM_1 = (r5 & m) | (t1 & n);
    GM_2 = (r6 & m) | (t2 & n);
    GM_3 = (r7 & m) | (t3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(X_0, GM_0);
    hi = mulhi(X_0, GM_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_0, GM_1);
    hi = mulhi(X_0, GM_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_1, GM_0);
    hi = mulhi(X_1, GM_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_0, GM_2);
    hi = mulhi(X_0, GM_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_1, GM_1);
    hi = mulhi(X_1, GM_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_2, GM_0);
    hi = mulhi(X_2, GM_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_0, GM_3);
    hi = mulhi(X_0, GM_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_1, GM_2);
    hi = mulhi(X_1, GM_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_2, GM_1);
    hi = mulhi(X_2, GM_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_3, GM_0);
    hi = mulhi(X_3, GM_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_1, GM_3);
    hi = mulhi(X_1, GM_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_2, GM_2);
    hi = mulhi(X_2, GM_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_3, GM_1);
    hi = mulhi(X_3, GM_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_2, GM_3);
    hi = mulhi(X_2, GM_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(X_3, GM_2);
    hi = mulhi(X_3, GM_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(X_3, GM_3);
    hi = mulhi(X_3, GM_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r7 = c0;
    k = 0;
    m = r0;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    t0 = sbb(r4, P6_P0, 0);
    t1 = sbb(r5, P6_P1, carry());
    t2 = sbb(r6, 0, carry());
    t3 = sbb(r7, P6_P3, carry());
    t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    BT_0 = (r4 & m) | (t0 & n);
    BT_1 = (r5 & m) | (t1 & n);
    BT_2 = (r6 & m) | (t2 & n);
    BT_3 = (r7 & m) | (t3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(Y_0, Z_0);
    hi = mulhi(Y_0, Z_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Z_1);
    hi = mulhi(Y_0, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_1, Z_0);
    hi = mulhi(Y_1, Z_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Z_2);
    hi = mulhi(Y_0, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_1, Z_1);
    hi = mulhi(Y_1, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_2, Z_0);
    hi = mulhi(Y_2, Z_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_0, Z_3);
    hi = mulhi(Y_0, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_1, Z_2);
    hi = mulhi(Y_1, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_2, Z_1);
    hi = mulhi(Y_2, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_3, Z_0);
    hi = mulhi(Y_3, Z_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_1, Z_3);
    hi = mulhi(Y_1, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_2, Z_2);
    hi = mulhi(Y_2, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_3, Z_1);
    hi = mulhi(Y_3, Z_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_2, Z_3);
    hi = mulhi(Y_2, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(Y_3, Z_2);
    hi = mulhi(Y_3, Z_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(Y_3, Z_3);
    hi = mulhi(Y_3, Z_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r7 = c0;
    k = 0;
    m = r0;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    t0 = sbb(r4, P6_P0, 0);
    t1 = sbb(r5, P6_P1, carry());
    t2 = sbb(r6, 0, carry());
    t3 = sbb(r7, P6_P3, carry());
    t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    Z3_0 = (r4 & m) | (t0 & n);
    Z3_1 = (r5 & m) | (t1 & n);
    Z3_2 = (r6 & m) | (t2 & n);
    Z3_3 = (r7 & m) | (t3 & n);
    s0 = adc(Z3_0, Z3_0, 0);
    s1 = adc(Z3_1, Z3_1, carry());
    s2 = adc(Z3_2, Z3_2, carry());
    s3 = adc(Z3_3, Z3_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    Z3_0 = (s0 & m) | (t0 & n);
    Z3_1 = (s1 & m) | (t1 & n);
    Z3_2 = (s2 & m) | (t2 & n);
    Z3_3 = (s3 & m) | (t3 & n);
    s0 = sbb(X_0, DL_0, 0);
    s1 = sbb(X_1, DL_1, carry());
    s2 = sbb(X_2, DL_2, carry());
    s3 = sbb(X_3, DL_3, carry());
    m = wsub(0, carry());
    k0 = m & P6_P0;
    k1 = m & P6_P1;
    k3 = m & P6_P3;
    s0 = adc(s0, k0, 0);
    s1 = adc(s1, k1, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, k3, carry());
    T1_0 = s0;
    T1_1 = s1;
    T1_2 = s2;
    T1_3 = s3;
    s0 = adc(X_0, DL_0, 0);
    s1 = adc(X_1, DL_1, carry());
    s2 = adc(X_2, DL_2, carry());
    s3 = adc(X_3, DL_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    T2_0 = (s0 & m) | (t0 & n);
    T2_1 = (s1 & m) | (t1 & n);
    T2_2 = (s2 & m) | (t2 & n);
    T2_3 = (s3 & m) | (t3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(T1_0, T2_0);
    hi = mulhi(T1_0, T2_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(T1_0, T2_1);
    hi = mulhi(T1_0, T2_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_1, T2_0);
    hi = mulhi(T1_1, T2_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(T1_0, T2_2);
    hi = mulhi(T1_0, T2_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_1, T2_1);
    hi = mulhi(T1_1, T2_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_2, T2_0);
    hi = mulhi(T1_2, T2_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(T1_0, T2_3);
    hi = mulhi(T1_0, T2_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_1, T2_2);
    hi = mulhi(T1_1, T2_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_2, T2_1);
    hi = mulhi(T1_2, T2_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_3, T2_0);
    hi = mulhi(T1_3, T2_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(T1_1, T2_3);
    hi = mulhi(T1_1, T2_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_2, T2_2);
    hi = mulhi(T1_2, T2_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_3, T2_1);
    hi = mulhi(T1_3, T2_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(T1_2, T2_3);
    hi = mulhi(T1_2, T2_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(T1_3, T2_2);
    hi = mulhi(T1_3, T2_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(T1_3, T2_3);
    hi = mulhi(T1_3, T2_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r7 = c0;
    k = 0;
    m = r0;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    t0 = sbb(r4, P6_P0, 0);
    t1 = sbb(r5, P6_P1, carry());
    t2 = sbb(r6, 0, carry());
    t3 = sbb(r7, P6_P3, carry());
    t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    AL_0 = (r4 & m) | (t0 & n);
    AL_1 = (r5 & m) | (t1 & n);
    AL_2 = (r6 & m) | (t2 & n);
    AL_3 = (r7 & m) | (t3 & n);
    s0 = adc(AL_0, AL_0, 0);
    s1 = adc(AL_1, AL_1, carry());
    s2 = adc(AL_2, AL_2, carry());
    s3 = adc(AL_3, AL_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    T1_0 = (s0 & m) | (t0 & n);
    T1_1 = (s1 & m) | (t1 & n);
    T1_2 = (s2 & m) | (t2 & n);
    T1_3 = (s3 & m) | (t3 & n);
    s0 = adc(T1_0, AL_0, 0);
    s1 = adc(T1_1, AL_1, carry());
    s2 = adc(T1_2, AL_2, carry());
    s3 = adc(T1_3, AL_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    AL_0 = (s0 & m) | (t0 & n);
    AL_1 = (s1 & m) | (t1 & n);
    AL_2 = (s2 & m) | (t2 & n);
    AL_3 = (s3 & m) | (t3 & n);
    s0 = adc(BT_0, BT_0, 0);
    s1 = adc(BT_1, BT_1, carry());
    s2 = adc(BT_2, BT_2, carry());
    s3 = adc(BT_3, BT_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    BT_0 = (s0 & m) | (t0 & n);
    BT_1 = (s1 & m) | (t1 & n);
    BT_2 = (s2 & m) | (t2 & n);
    BT_3 = (s3 & m) | (t3 & n);
    s0 = adc(BT_0, BT_0, 0);
    s1 = adc(BT_1, BT_1, carry());
    s2 = adc(BT_2, BT_2, carry());
    s3 = adc(BT_3, BT_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    BT_0 = (s0 & m) | (t0 & n);
    BT_1 = (s1 & m) | (t1 & n);
    BT_2 = (s2 & m) | (t2 & n);
    BT_3 = (s3 & m) | (t3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(AL_0, AL_1);
    hi = mulhi(AL_0, AL_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_0, AL_2);
    hi = mulhi(AL_0, AL_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_0, AL_3);
    hi = mulhi(AL_0, AL_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_1, AL_2);
    hi = mulhi(AL_1, AL_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_1, AL_3);
    hi = mulhi(AL_1, AL_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_2, AL_3);
    hi = mulhi(AL_2, AL_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(AL_0, AL_0);
    hi = mulhi(AL_0, AL_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(AL_1, AL_1);
    hi = mulhi(AL_1, AL_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(AL_2, AL_2);
    hi = mulhi(AL_2, AL_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(AL_3, AL_3);
    hi = mulhi(AL_3, AL_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    k = 0;
    m = r0;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    t0 = sbb(r4, P6_P0, 0);
    t1 = sbb(r5, P6_P1, carry());
    t2 = sbb(r6, 0, carry());
    t3 = sbb(r7, P6_P3, carry());
    t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    X3_0 = (r4 & m) | (t0 & n);
    X3_1 = (r5 & m) | (t1 & n);
    X3_2 = (r6 & m) | (t2 & n);
    X3_3 = (r7 & m) | (t3 & n);
    s0 = adc(BT_0, BT_0, 0);
    s1 = adc(BT_1, BT_1, carry());
    s2 = adc(BT_2, BT_2, carry());
    s3 = adc(BT_3, BT_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    T1_0 = (s0 & m) | (t0 & n);
    T1_1 = (s1 & m) | (t1 & n);
    T1_2 = (s2 & m) | (t2 & n);
    T1_3 = (s3 & m) | (t3 & n);
    s0 = sbb(X3_0, T1_0, 0);
    s1 = sbb(X3_1, T1_1, carry());
    s2 = sbb(X3_2, T1_2, carry());
    s3 = sbb(X3_3, T1_3, carry());
    m = wsub(0, carry());
    k0 = m & P6_P0;
    k1 = m & P6_P1;
    k3 = m & P6_P3;
    s0 = adc(s0, k0, 0);
    s1 = adc(s1, k1, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, k3, carry());
    X3_0 = s0;
    X3_1 = s1;
    X3_2 = s2;
    X3_3 = s3;
    s0 = sbb(BT_0, X3_0, 0);
    s1 = sbb(BT_1, X3_1, carry());
    s2 = sbb(BT_2, X3_2, carry());
    s3 = sbb(BT_3, X3_3, carry());
    m = wsub(0, carry());
    k0 = m & P6_P0;
    k1 = m & P6_P1;
    k3 = m & P6_P3;
    s0 = adc(s0, k0, 0);
    s1 = adc(s1, k1, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, k3, carry());
    T1_0 = s0;
    T1_1 = s1;
    T1_2 = s2;
    T1_3 = s3;
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(AL_0, T1_0);
    hi = mulhi(AL_0, T1_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_0, T1_1);
    hi = mulhi(AL_0, T1_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_1, T1_0);
    hi = mulhi(AL_1, T1_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_0, T1_2);
    hi = mulhi(AL_0, T1_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_1, T1_1);
    hi = mulhi(AL_1, T1_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_2, T1_0);
    hi = mulhi(AL_2, T1_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_0, T1_3);
    hi = mulhi(AL_0, T1_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_1, T1_2);
    hi = mulhi(AL_1, T1_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_2, T1_1);
    hi = mulhi(AL_2, T1_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_3, T1_0);
    hi = mulhi(AL_3, T1_0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_1, T1_3);
    hi = mulhi(AL_1, T1_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_2, T1_2);
    hi = mulhi(AL_2, T1_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_3, T1_1);
    hi = mulhi(AL_3, T1_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_2, T1_3);
    hi = mulhi(AL_2, T1_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(AL_3, T1_2);
    hi = mulhi(AL_3, T1_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(AL_3, T1_3);
    hi = mulhi(AL_3, T1_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r7 = c0;
    k = 0;
    m = r0;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    t0 = sbb(r4, P6_P0, 0);
    t1 = sbb(r5, P6_P1, carry());
    t2 = sbb(r6, 0, carry());
    t3 = sbb(r7, P6_P3, carry());
    t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    Y3_0 = (r4 & m) | (t0 & n);
    Y3_1 = (r5 & m) | (t1 & n);
    Y3_2 = (r6 & m) | (t2 & n);
    Y3_3 = (r7 & m) | (t3 & n);
    c0 = 0;
    c1 = 0;
    c2 = 0;
    lo = wmul(GM_0, GM_1);
    hi = mulhi(GM_0, GM_1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(GM_0, GM_2);
    hi = mulhi(GM_0, GM_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(GM_0, GM_3);
    hi = mulhi(GM_0, GM_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(GM_1, GM_2);
    hi = mulhi(GM_1, GM_2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(GM_1, GM_3);
    hi = mulhi(GM_1, GM_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(GM_2, GM_3);
    hi = mulhi(GM_2, GM_3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    r6 = c0;
    r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(GM_0, GM_0);
    hi = mulhi(GM_0, GM_0);
    r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(GM_1, GM_1);
    hi = mulhi(GM_1, GM_1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(GM_2, GM_2);
    hi = mulhi(GM_2, GM_2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(GM_3, GM_3);
    hi = mulhi(GM_3, GM_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    k = 0;
    m = r0;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r1 = adc(r1, w1, 0);
    r2 = adc(r2, h1, carry());
    r3 = adc(r3, l3, carry());
    r4 = adc(r4, h3, carry());
    k = carry();
    m = r1;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r2 = adc(r2, w1, 0);
    r3 = adc(r3, h1, carry());
    r4 = adc(r4, l3, carry());
    r5 = adc(r5, h3, carry());
    k = carry();
    m = r2;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r3 = adc(r3, w1, 0);
    r4 = adc(r4, h1, carry());
    r5 = adc(r5, l3, carry());
    r6 = adc(r6, h3, carry());
    k = carry();
    m = r3;
    l1 = wmul(m, P6_P1);
    h1 = mulhi(m, P6_P1);
    l3 = wmul(m, P6_P3);
    h3 = mulhi(m, P6_P3);
    w1 = adc(m, l1, 0);
    h1 = wadd(h1, carry());
    h3 = wadd(h3, k);
    r4 = adc(r4, w1, 0);
    r5 = adc(r5, h1, carry());
    r6 = adc(r6, l3, carry());
    r7 = adc(r7, h3, carry());
    k = carry();
    t0 = sbb(r4, P6_P0, 0);
    t1 = sbb(r5, P6_P1, carry());
    t2 = sbb(r6, 0, carry());
    t3 = sbb(r7, P6_P3, carry());
    t4 = sbb(k, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    GM_0 = (r4 & m) | (t0 & n);
    GM_1 = (r5 & m) | (t1 & n);
    GM_2 = (r6 & m) | (t2 & n);
    GM_3 = (r7 & m) | (t3 & n);
    s0 = adc(GM_0, GM_0, 0);
    s1 = adc(GM_1, GM_1, carry());
    s2 = adc(GM_2, GM_2, carry());
    s3 = adc(GM_3, GM_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    GM_0 = (s0 & m) | (t0 & n);
    GM_1 = (s1 & m) | (t1 & n);
    GM_2 = (s2 & m) | (t2 & n);
    GM_3 = (s3 & m) | (t3 & n);
    s0 = adc(GM_0, GM_0, 0);
    s1 = adc(GM_1, GM_1, carry());
    s2 = adc(GM_2, GM_2, carry());
    s3 = adc(GM_3, GM_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    GM_0 = (s0 & m) | (t0 & n);
    GM_1 = (s1 & m) | (t1 & n);
    GM_2 = (s2 & m) | (t2 & n);
    GM_3 = (s3 & m) | (t3 & n);
    s0 = adc(GM_0, GM_0, 0);
    s1 = adc(GM_1, GM_1, carry());
    s2 = adc(GM_2, GM_2, carry());
    s3 = adc(GM_3, GM_3, carry());
    s4 = carry();
    t0 = sbb(s0, P6_P0, 0);
    t1 = sbb(s1, P6_P1, carry());
    t2 = sbb(s2, 0, carry());
    t3 = sbb(s3, P6_P3, carry());
    t4 = sbb(s4, 0, carry());
    m = wsub(0, carry());
    n = not(m);
    GM_0 = (s0 & m) | (t0 & n);
    GM_1 = (s1 & m) | (t1 & n);
    GM_2 = (s2 & m) | (t2 & n);
    GM_3 = (s3 & m) | (t3 & n);
    s0 = sbb(Y3_0, GM_0, 0);
    s1 = sbb(Y3_1, GM_1, carry());
    s2 = sbb(Y3_2, GM_2, carry());
    s3 = sbb(Y3_3, GM_3, carry());
    m = wsub(0, carry());
    k0 = m & P6_P0;
    k1 = m & P6_P1;
    k3 = m & P6_P3;
    s0 = adc(s0, k0, 0);
    s1 = adc(s1, k1, carry());
    s2 = adc(s2, 0, carry());
    s3 = adc(s3, k3, carry());
    Y3_0 = s0;
    Y3_1 = s1;
    Y3_2 = s2;
    Y3_3 = s3;
    p6v[qb + 0] = X3_0;
    p6v[qb + 1] = X3_1;
    p6v[qb + 2] = X3_2;
    p6v[qb + 3] = X3_3;
    p6v[qb + 4] = Y3_0;
    p6v[qb + 5] = Y3_1;
    p6v[qb + 6] = Y3_2;
    p6v[qb + 7] = Y3_3;
    p6v[qb + 8] = Z3_0;
    p6v[qb + 9] = Z3_1;
    p6v[qb + 10] = Z3_2;
    p6v[qb + 11] = Z3_3;
    return 0;
}

// The tail shared by the additions into P6_ACC: u1, s1 (P6_T + 10, + 12),
// h = u2 - u1, r = s2 - s1 (P6_T + 14, + 15) are ready and Z3 / h is in
// P6_ACC + 2 already; finishes X3, Y3, Z3 *= h, or doubles / goes to
// infinity when h = 0.
fn p6_addtail() -> u64 {
    let u1 = P6_T + 10;
    let s1 = P6_T + 12;
    let h = P6_T + 14;
    let r = P6_T + 15;
    let h2 = P6_T + 16;
    let h3 = P6_T + 17;
    let v = P6_T + 18;
    let x3 = P6_T + 19;
    if p6_iszero(h) == 1 {
        if p6_iszero(r) == 1 {
            // Z3 was not scaled yet: P6_ACC is still P1 (= P2).
            p6_dbl(P6_ACC, P6_ACC);
        } else {
            p6_inf = 1;
        }
        return 0;
    }
    ct_p6_sqr(h2, h);
    ct_p6_mul(h3, h, h2);
    ct_p6_mul(v, u1, h2);
    ct_p6_sqr(x3, r);
    ct_p6_sub(x3, x3, h3);
    ct_p6_sub(x3, x3, v);
    ct_p6_sub(x3, x3, v);
    ct_p6_mul(P6_ACC + 2, P6_ACC + 2, h);
    ct_p6_sub(v, v, x3);
    ct_p6_mul(v, v, r);
    ct_p6_mul(h3, s1, h3);
    ct_p6_sub(P6_ACC + 1, v, h3);
    ct_p6_copy(P6_ACC, x3);
    return 0;
}

// P6_ACC += the affine point (x, y) (add-1998-cmo-2 with Z2 = 1, 8M + 3S).
@pre(x < P6_NS && y < P6_NS)
fn p6_madd(x: u64, y: u64) -> u64 {
    if p6_inf == 1 {
        ct_p6_copy(P6_ACC, x);
        ct_p6_copy(P6_ACC + 1, y);
        ct_p6_copy(P6_ACC + 2, P6_ONE);
        p6_inf = 0;
        return 0;
    }
    let z1z1 = P6_T + 8;
    let u1 = P6_T + 10;
    let u2 = P6_T + 11;
    let s1 = P6_T + 12;
    let s2 = P6_T + 13;
    let h = P6_T + 14;
    let r = P6_T + 15;
    ct_p6_sqr(z1z1, P6_ACC + 2);
    ct_p6_mul(u2, x, z1z1);
    ct_p6_mul(s2, y, P6_ACC + 2);
    ct_p6_mul(s2, s2, z1z1);
    ct_p6_copy(u1, P6_ACC);
    ct_p6_copy(s1, P6_ACC + 1);
    ct_p6_sub(h, u2, u1);
    ct_p6_sub(r, s2, s1);
    p6_addtail();
    return 0;
}

// P6_ACC += the Jacobian point (x, y, z) (add-1998-cmo-2, 12M + 4S).
@pre(x < P6_NS && y < P6_NS && z < P6_NS)
fn p6_jadd(x: u64, y: u64, z: u64) -> u64 {
    if p6_inf == 1 {
        ct_p6_copy(P6_ACC, x);
        ct_p6_copy(P6_ACC + 1, y);
        ct_p6_copy(P6_ACC + 2, z);
        p6_inf = 0;
        return 0;
    }
    let z1z1 = P6_T + 8;
    let z2z2 = P6_T + 9;
    let u1 = P6_T + 10;
    let u2 = P6_T + 11;
    let s1 = P6_T + 12;
    let s2 = P6_T + 13;
    let h = P6_T + 14;
    let r = P6_T + 15;
    ct_p6_sqr(z1z1, P6_ACC + 2);
    ct_p6_sqr(z2z2, z);
    ct_p6_mul(u1, P6_ACC, z2z2);
    ct_p6_mul(u2, x, z1z1);
    ct_p6_mul(s1, P6_ACC + 1, z);
    ct_p6_mul(s1, s1, z2z2);
    ct_p6_mul(s2, y, P6_ACC + 2);
    ct_p6_mul(s2, s2, z1z1);
    ct_p6_sub(h, u2, u1);
    ct_p6_sub(r, s2, s1);
    if p6_iszero(h) == 0 {
        ct_p6_mul(P6_ACC + 2, P6_ACC + 2, z);
    }
    p6_addtail();
    return 0;
}

// ---- scalars mod n on 64-bit limbs: s^-1 (public) ----

const P6N_0 = 17562291160714782033;
const P6N_1 = 13611842547513532036;
const P6N_2 = 18446744073709551615;
const P6N_3 = 18446744069414584320;
const P6N_INV = 14758798090332847183;   // -n^-1 mod 2^64
const P6N_R2 = 0;     // 2^512 mod n
const P6N_ONE = 1;    // 1 (plain)
const P6N_A = 2;
const P6N_ACC = 3;
const P6N_U = 4;
const P6N_TAB = 8;    // a^j 2^256 mod n, j < 16

var p6n: [u64; 96];

// d = a b 2^-256 mod n (Montgomery; a, b < n; d may alias a or b).
fn p6_nmul(d: u64, a: u64, b: u64) -> u64 {
    let a0 = p6n[a * 4 + 0];
    let a1 = p6n[a * 4 + 1];
    let a2 = p6n[a * 4 + 2];
    let a3 = p6n[a * 4 + 3];
    let b0 = p6n[b * 4 + 0];
    let b1 = p6n[b * 4 + 1];
    let b2 = p6n[b * 4 + 2];
    let b3 = p6n[b * 4 + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = 0;
    let hi = 0;
    lo = wmul(a0, b0);
    hi = mulhi(a0, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r0 = c0;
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
    let r1 = c0;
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
    let r2 = c0;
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
    let r3 = c0;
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
    let r4 = c0;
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
    let r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a3, b3);
    hi = mulhi(a3, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r6 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r7 = c0;
    let pend = 0;
    let ca = 0;
    let m = 0;
    m = wmul(r0, P6N_INV);
    lo = wmul(m, P6N_0);
    r0 = adc(r0, lo, 0);
    lo = wmul(m, P6N_1);
    r1 = adc(r1, lo, carry());
    lo = wmul(m, P6N_2);
    r2 = adc(r2, lo, carry());
    lo = wmul(m, P6N_3);
    r3 = adc(r3, lo, carry());
    r4 = adc(r4, pend, carry());
    ca = carry();
    hi = mulhi(m, P6N_0);
    r1 = adc(r1, hi, 0);
    hi = mulhi(m, P6N_1);
    r2 = adc(r2, hi, carry());
    hi = mulhi(m, P6N_2);
    r3 = adc(r3, hi, carry());
    hi = mulhi(m, P6N_3);
    r4 = adc(r4, hi, carry());
    pend = ca + carry();
    m = wmul(r1, P6N_INV);
    lo = wmul(m, P6N_0);
    r1 = adc(r1, lo, 0);
    lo = wmul(m, P6N_1);
    r2 = adc(r2, lo, carry());
    lo = wmul(m, P6N_2);
    r3 = adc(r3, lo, carry());
    lo = wmul(m, P6N_3);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, pend, carry());
    ca = carry();
    hi = mulhi(m, P6N_0);
    r2 = adc(r2, hi, 0);
    hi = mulhi(m, P6N_1);
    r3 = adc(r3, hi, carry());
    hi = mulhi(m, P6N_2);
    r4 = adc(r4, hi, carry());
    hi = mulhi(m, P6N_3);
    r5 = adc(r5, hi, carry());
    pend = ca + carry();
    m = wmul(r2, P6N_INV);
    lo = wmul(m, P6N_0);
    r2 = adc(r2, lo, 0);
    lo = wmul(m, P6N_1);
    r3 = adc(r3, lo, carry());
    lo = wmul(m, P6N_2);
    r4 = adc(r4, lo, carry());
    lo = wmul(m, P6N_3);
    r5 = adc(r5, lo, carry());
    r6 = adc(r6, pend, carry());
    ca = carry();
    hi = mulhi(m, P6N_0);
    r3 = adc(r3, hi, 0);
    hi = mulhi(m, P6N_1);
    r4 = adc(r4, hi, carry());
    hi = mulhi(m, P6N_2);
    r5 = adc(r5, hi, carry());
    hi = mulhi(m, P6N_3);
    r6 = adc(r6, hi, carry());
    pend = ca + carry();
    m = wmul(r3, P6N_INV);
    lo = wmul(m, P6N_0);
    r3 = adc(r3, lo, 0);
    lo = wmul(m, P6N_1);
    r4 = adc(r4, lo, carry());
    lo = wmul(m, P6N_2);
    r5 = adc(r5, lo, carry());
    lo = wmul(m, P6N_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, pend, carry());
    ca = carry();
    hi = mulhi(m, P6N_0);
    r4 = adc(r4, hi, 0);
    hi = mulhi(m, P6N_1);
    r5 = adc(r5, hi, carry());
    hi = mulhi(m, P6N_2);
    r6 = adc(r6, hi, carry());
    hi = mulhi(m, P6N_3);
    r7 = adc(r7, hi, carry());
    pend = ca + carry();
    let t0 = sbb(r4, P6N_0, 0);
    let t1 = sbb(r5, P6N_1, carry());
    let t2 = sbb(r6, P6N_2, carry());
    let t3 = sbb(r7, P6N_3, carry());
    let t4 = sbb(pend, 0, carry());
    m = wsub(0, carry());
    let nm = not(m);
    p6n[d * 4 + 0] = (r4 & m) | (t0 & nm);
    p6n[d * 4 + 1] = (r5 & m) | (t1 & nm);
    p6n[d * 4 + 2] = (r6 & m) | (t2 & nm);
    p6n[d * 4 + 3] = (r7 & m) | (t3 & nm);
    return 0;
}

// d = a^2 2^-256 mod n (Montgomery; a < n).
fn p6_nsqr(d: u64, a: u64) -> u64 {
    let a0 = p6n[a * 4 + 0];
    let a1 = p6n[a * 4 + 1];
    let a2 = p6n[a * 4 + 2];
    let a3 = p6n[a * 4 + 3];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = wmul(a0, a1);
    let hi = mulhi(a0, a1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, a2);
    hi = mulhi(a0, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a0, a3);
    hi = mulhi(a0, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, a2);
    hi = mulhi(a1, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a1, a3);
    hi = mulhi(a1, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    lo = wmul(a2, a3);
    hi = mulhi(a2, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r5 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r6 = c0;
    let r7 = c1;
    r1 = adc(r1, r1, 0);
    r2 = adc(r2, r2, carry());
    r3 = adc(r3, r3, carry());
    r4 = adc(r4, r4, carry());
    r5 = adc(r5, r5, carry());
    r6 = adc(r6, r6, carry());
    r7 = adc(r7, r7, carry());
    lo = wmul(a0, a0);
    hi = mulhi(a0, a0);
    let r0 = lo;
    r1 = adc(r1, hi, 0);
    lo = wmul(a1, a1);
    hi = mulhi(a1, a1);
    r2 = adc(r2, lo, carry());
    r3 = adc(r3, hi, carry());
    lo = wmul(a2, a2);
    hi = mulhi(a2, a2);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, hi, carry());
    lo = wmul(a3, a3);
    hi = mulhi(a3, a3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, hi, carry());
    let pend = 0;
    let ca = 0;
    let m = 0;
    m = wmul(r0, P6N_INV);
    lo = wmul(m, P6N_0);
    r0 = adc(r0, lo, 0);
    lo = wmul(m, P6N_1);
    r1 = adc(r1, lo, carry());
    lo = wmul(m, P6N_2);
    r2 = adc(r2, lo, carry());
    lo = wmul(m, P6N_3);
    r3 = adc(r3, lo, carry());
    r4 = adc(r4, pend, carry());
    ca = carry();
    hi = mulhi(m, P6N_0);
    r1 = adc(r1, hi, 0);
    hi = mulhi(m, P6N_1);
    r2 = adc(r2, hi, carry());
    hi = mulhi(m, P6N_2);
    r3 = adc(r3, hi, carry());
    hi = mulhi(m, P6N_3);
    r4 = adc(r4, hi, carry());
    pend = ca + carry();
    m = wmul(r1, P6N_INV);
    lo = wmul(m, P6N_0);
    r1 = adc(r1, lo, 0);
    lo = wmul(m, P6N_1);
    r2 = adc(r2, lo, carry());
    lo = wmul(m, P6N_2);
    r3 = adc(r3, lo, carry());
    lo = wmul(m, P6N_3);
    r4 = adc(r4, lo, carry());
    r5 = adc(r5, pend, carry());
    ca = carry();
    hi = mulhi(m, P6N_0);
    r2 = adc(r2, hi, 0);
    hi = mulhi(m, P6N_1);
    r3 = adc(r3, hi, carry());
    hi = mulhi(m, P6N_2);
    r4 = adc(r4, hi, carry());
    hi = mulhi(m, P6N_3);
    r5 = adc(r5, hi, carry());
    pend = ca + carry();
    m = wmul(r2, P6N_INV);
    lo = wmul(m, P6N_0);
    r2 = adc(r2, lo, 0);
    lo = wmul(m, P6N_1);
    r3 = adc(r3, lo, carry());
    lo = wmul(m, P6N_2);
    r4 = adc(r4, lo, carry());
    lo = wmul(m, P6N_3);
    r5 = adc(r5, lo, carry());
    r6 = adc(r6, pend, carry());
    ca = carry();
    hi = mulhi(m, P6N_0);
    r3 = adc(r3, hi, 0);
    hi = mulhi(m, P6N_1);
    r4 = adc(r4, hi, carry());
    hi = mulhi(m, P6N_2);
    r5 = adc(r5, hi, carry());
    hi = mulhi(m, P6N_3);
    r6 = adc(r6, hi, carry());
    pend = ca + carry();
    m = wmul(r3, P6N_INV);
    lo = wmul(m, P6N_0);
    r3 = adc(r3, lo, 0);
    lo = wmul(m, P6N_1);
    r4 = adc(r4, lo, carry());
    lo = wmul(m, P6N_2);
    r5 = adc(r5, lo, carry());
    lo = wmul(m, P6N_3);
    r6 = adc(r6, lo, carry());
    r7 = adc(r7, pend, carry());
    ca = carry();
    hi = mulhi(m, P6N_0);
    r4 = adc(r4, hi, 0);
    hi = mulhi(m, P6N_1);
    r5 = adc(r5, hi, carry());
    hi = mulhi(m, P6N_2);
    r6 = adc(r6, hi, carry());
    hi = mulhi(m, P6N_3);
    r7 = adc(r7, hi, carry());
    pend = ca + carry();
    let t0 = sbb(r4, P6N_0, 0);
    let t1 = sbb(r5, P6N_1, carry());
    let t2 = sbb(r6, P6N_2, carry());
    let t3 = sbb(r7, P6N_3, carry());
    let t4 = sbb(pend, 0, carry());
    m = wsub(0, carry());
    let nm = not(m);
    p6n[d * 4 + 0] = (r4 & m) | (t0 & nm);
    p6n[d * 4 + 1] = (r5 & m) | (t1 & nm);
    p6n[d * 4 + 2] = (r6 & m) | (t2 & nm);
    p6n[d * 4 + 3] = (r7 & m) | (t3 & nm);
    return 0;
}

// p6n slot d = p2f slot s.
fn p6_nfrom32(d: u64, s: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        p6n[d * 4 + i] = p2f[s * 8 + 2 * i] | (p2f[s * 8 + 2 * i + 1] << 32);
        i = i + 1;
    }
    return 0;
}

// p2f slot s = p6n slot d.
fn p6_nto32(s: u64, d: u64) -> u64 {
    let i = 0;
    while i < 4 fuel 4 {
        p2f[s * 8 + 2 * i] = p6n[d * 4 + i] & P2_M32;
        p2f[s * 8 + 2 * i + 1] = p6n[d * 4 + i] >> 32;
        i = i + 1;
    }
    return 0;
}

// p2f slots u1 = e / s, u2 = r / s mod n (e < n; r, s in [1, n-1]): s^-1 in
// Montgomery form as s^(n-2) with fixed 4-bit windows over the public
// exponent, then one Montgomery product each leaves u1, u2 plain.
fn p6_u1u2(u1: u64, u2: u64, e: u64, r: u64, s: u64) -> u64 {
    p6n[P6N_R2 * 4] = 9449762124159643298;
    p6n[P6N_R2 * 4 + 1] = 5087230966250696614;
    p6n[P6N_R2 * 4 + 2] = 2901921493521525849;
    p6n[P6N_R2 * 4 + 3] = 7413256579398063648;
    p6_nfrom32(P6N_A, s);
    p6_nmul(P6N_TAB + 1, P6N_A, P6N_R2);
    let j = 2;
    while j < 16 fuel 14 {
        p6_nmul(P6N_TAB + j, P6N_TAB + j - 1, P6N_TAB + 1);
        j = j + 1;
    }
    // the top digit of n - 2 is 15
    let acc = P6N_ACC;
    let i = 0;
    while i < 4 fuel 4 {
        p6n[acc * 4 + i] = p6n[(P6N_TAB + 15) * 4 + i];
        i = i + 1;
    }
    i = 1;
    while i < 64 fuel 63 {
        let k = 63 - i;
        let digit = (p2f[P2_NM2 * 8 + (k >> 3)] >> (4 * (k & 7))) & 15;
        p6_nsqr(acc, acc);
        p6_nsqr(acc, acc);
        p6_nsqr(acc, acc);
        p6_nsqr(acc, acc);
        if digit != 0 {
            p6_nmul(acc, acc, P6N_TAB + digit);
        }
        i = i + 1;
    }
    p6_nfrom32(P6N_U, e);
    p6_nmul(P6N_U, P6N_U, acc);
    p6_nto32(u1, P6N_U);
    p6_nfrom32(P6N_U, r);
    p6_nmul(P6N_U, P6N_U, acc);
    p6_nto32(u2, P6N_U);
    return 0;
}

// ---- u1 G + u2 Q ----

// Bits [bit, bit + now) of slot a (now <= 8); zeros past bit 255.
@pre(a < P2_NS && bit < 256 && now <= 8)
fn p2_bits(a: u64, bit: u64, now: u64) -> u64 {
    let li = bit >> 5;
    let lo = p2f[a * 8 + li];
    let hi = 0;
    if li < 7 {
        hi = p2f[a * 8 + li + 1];
    }
    return ((lo | (hi << 32)) >> (bit & 31)) & ((1 << now) - 1);
}

// wNAF of the 256-bit slot a with window w into p2_naf[264 * which ..]:
// 0, or 2 * |digit| + (1 if digit < 0) at bit i (i <= 256).
@pre(which < 2 && a < P2_NS && w >= 1 && w <= 8)
fn p2_wnaf(which: u64, a: u64, w: u64) -> u64 {
    let base = 264 * which;
    let i = 0;
    while i < 264 fuel 264 {
        p2_naf[base + i] = 0;
        i = i + 1;
    }
    let carry = 0;
    let bit = 0;
    // Each pass steps bit by at least 1, so it counts the passes for the fuel.
    let it = 0;
    while it < 256 && bit < 256 fuel 256 {
        it = it + 1;
        if p2_bits(a, bit, 1) == carry {
            bit = bit + 1;
        } else {
            // now <= w <= 8; past the end it is 256 - bit < w.
            let now = w;
            if now > 256 - bit {
                now = ((255 - bit) & 7) + 1;
            }
            let word = (p2_bits(a, bit, now) & 255) + carry;
            carry = (word >> (w - 1)) & 1;
            let code = word * 2;
            let full = 1 << w;
            if carry == 1 && word <= full {
                code = (full - word) * 2 + 1;
            }
            p2_naf[base + bit] = code;
            bit = bit + now;
        }
    }
    if carry == 1 {
        p2_naf[base + 256] = 2;
    }
    return 0;
}


// ---- u1 G + u2 Q ----

// P6_ACC = u1 G + u2 Q (p2f scalar slots < n; Q in P6_QP); returns 1 when
// the result is the point at infinity. One pass of <= 257 doublings over
// two wNAF streams: window P2_GWIN over the constant affine G table (mixed
// additions) and window 5 over the per-call Jacobian table Q, 3Q, ..., 15Q.
@pre(u1 < P2_NS && u2 < P2_NS)
fn p6_shamir(u1: u64, u2: u64) -> u64 {
    ct_p6_copy(P6_QTAB, P6_QP);
    ct_p6_copy(P6_QTAB + 1, P6_QP + 1);
    ct_p6_neg(P6_QTAB + 2, P6_QP + 1);
    ct_p6_copy(P6_QTAB + 3, P6_ONE);
    p6_dbl(P6_QD, P6_QP);
    ct_p6_copy(P6_ACC, P6_QP);
    ct_p6_copy(P6_ACC + 1, P6_QP + 1);
    ct_p6_copy(P6_ACC + 2, P6_ONE);
    p6_inf = 0;
    let j = 1;
    while j < 8 fuel 7 {
        // (2j + 1) Q = (2j - 1) Q + 2Q: never a doubling or infinity for
        // the prime order n.
        p6_jadd(P6_QD, P6_QD + 1, P6_QD + 2);
        let e = P6_QTAB + 4 * j;
        ct_p6_copy(e, P6_ACC);
        ct_p6_copy(e + 1, P6_ACC + 1);
        ct_p6_neg(e + 2, P6_ACC + 1);
        ct_p6_copy(e + 3, P6_ACC + 2);
        j = j + 1;
    }
    p2_wnaf(0, u1, P2_GWIN);
    p2_wnaf(1, u2, 5);
    let top = 0;
    let k = 0;
    while k <= 256 fuel 257 {
        if (p2_naf[k] | p2_naf[264 + k]) != 0 {
            top = k;
        }
        k = k + 1;
    }
    p6_inf = 1;
    let i = 0;
    while i <= top fuel 257 {
        k = top - i;
        if p6_inf == 0 {
            p6_dbl(P6_ACC, P6_ACC);
        }
        let c = p2_naf[k];
        if c != 0 {
            let e = P6_GTAB + 3 * (c >> 2);
            p6_madd(e, e + 1 + (c & 1));
        }
        c = p2_naf[264 + k];
        if c != 0 {
            let f = P6_QTAB + 4 * (c >> 2);
            p6_jadd(f, f + 1 + (c & 1), f + 3);
        }
        i = i + 1;
    }
    return p6_inf;
}

// ---- per-key comb tables for repeated public keys ----
//
// A key that verifies twice (a passkey's transactions, the same transaction
// seen by the pool and again at block import) gets cached tables: odd
// multiples (2j + 1) 2^(64 k) Q, j < 8, k < 4, affine. With the matching
// constant tables of 2^(64 k) G (window 8, built on first use) u1 G + u2 Q
// splits both scalars into four 64-bit chunks and needs ~64 doublings
// instead of ~256. The first sighting only records the key (unique keys pay
// nothing but the lookups); the second builds its tables (~192 doublings and
// one batch inversion). P6_CN entries, filled round-robin; p6_cache_off = 1
// turns it off (the bench's distinct-key mode).

const P6_CN = 16;
const P6_CP = 452;    // 2^(64 k) P while building, X, Y, Z
const P6_CG = 464;    // (2j + 1) 2^(64 k) G at P6_CG + 192 k + 3 j: x, y, -y (j < 64)
const P6_CQ = 1232;   // entry c: (2j + 1) 2^(64 k) Q at P6_CQ + 96 c + 24 k + 3 j

var p6_ckey: [u64; 128];
var p6_cval: [u64; 16];
var p6_skey: [u64; 128];
var p6_sval: [u64; 16];
var p6_cnext: u64;
var p6_snext: u64;
var p6_cg_ready: u64;
var p6_cache_off: u64;
@range(1023) var p6_naf: [u64; 528];

// 64-bit word i of the public key P2_X (i < 4), P2_Y (i >= 4).
fn p6_keyw(i: u64) -> u64 {
    let s = P2_X;
    if i >= 4 {
        s = P2_Y;
    }
    let j = i & 3;
    return p2f[s * 8 + 2 * j] | (p2f[s * 8 + 2 * j + 1] << 32);
}

fn p6_keyat(c: u64, seen: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let w = p6_ckey[c * 8 + i];
        if seen == 1 {
            w = p6_skey[c * 8 + i];
        }
        if w != p6_keyw(i) {
            return 0;
        }
        i = i + 1;
    }
    return 1;
}

// Entries base + 3 j (X, Y; Z in P6_GZ + j), j < n <= 64, to affine x, y,
// -y with one inversion (Montgomery's trick over P6_GP + j = Z_0 ... Z_j).
@pre(n >= 1 && n <= 64 && base < P6_NS)
fn p6_batch_affine(base: u64, n: u64) -> u64 {
    ct_p6_copy(P6_GP, P6_GZ);
    let j = 1;
    while j < n fuel 63 {
        ct_p6_mul(P6_GP + j, P6_GP + j - 1, P6_GZ + j);
        j = j + 1;
    }
    let inv = P6_V;
    let zi = P6_V + 1;
    let zi2 = P6_V + 2;
    ct_p6_inv(inv, P6_GP + n - 1);
    j = n;
    while j > 0 fuel 64 {
        j = j - 1;
        let e = base + 3 * j;
        if j == 0 {
            ct_p6_copy(zi, inv);
        } else {
            ct_p6_mul(zi, inv, P6_GP + j - 1);
            ct_p6_mul(inv, inv, P6_GZ + j);
        }
        // Every caller's table fits p6v: a table past it halts.
        if e >= P6_NS - 2 {
            rt_fatal(71);
        }
        if e < P6_NS - 2 {
            ct_p6_sqr(zi2, zi);
            ct_p6_mul(e, e, zi2);
            ct_p6_mul(zi2, zi2, zi);
            ct_p6_mul(e + 1, e + 1, zi2);
            ct_p6_neg(e + 2, e + 1);
        }
    }
    return 0;
}

// The odd multiples (2j + 1) P, j < ne, of P = P6_CP (Jacobian) as entries
// base + 3 j (X, Y) with Z in P6_GZ + z0 + j.
@pre(ne <= 64 && base < P6_NS && z0 < P6_NS)
fn p6_odd_jac(base: u64, ne: u64, z0: u64) -> u64 {
    p6_dbl(P6_QD, P6_CP);
    ct_p6_copy(P6_ACC, P6_CP);
    ct_p6_copy(P6_ACC + 1, P6_CP + 1);
    ct_p6_copy(P6_ACC + 2, P6_CP + 2);
    p6_inf = 0;
    let j = 0;
    while j < ne fuel 64 {
        if j > 0 {
            p6_jadd(P6_QD, P6_QD + 1, P6_QD + 2);
        }
        let e = base + 3 * j;
        // Every caller's table fits p6v: a table past it halts.
        let zj = P6_GZ + z0 + j;
        if e >= P6_NS - 1 || zj >= P6_NS {
            rt_fatal(71);
        }
        if e < P6_NS - 1 && zj < P6_NS {
            ct_p6_copy(e, P6_ACC);
            ct_p6_copy(e + 1, P6_ACC + 1);
            ct_p6_copy(zj, P6_ACC + 2);
        }
        j = j + 1;
    }
    return 0;
}

// P6_CP = 2^64 P6_CP.
@total fn p6_cp_shift() -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        p6_dbl(P6_CP, P6_CP);
        i = i + 1;
    }
    return 0;
}

// The constant comb tables of G, once.
fn p6_comb_g() -> u64 {
    if p6_cg_ready == 1 {
        return 0;
    }
    ct_p6_copy(P6_CP, P6_GTAB);
    ct_p6_copy(P6_CP + 1, P6_GTAB + 1);
    ct_p6_copy(P6_CP + 2, P6_ONE);
    let k = 0;
    while k < 4 fuel 4 {
        if k > 0 {
            p6_cp_shift();
        }
        p6_odd_jac(P6_CG + 192 * k, 64, 0);
        p6_batch_affine(P6_CG + 192 * k, 64);
        k = k + 1;
    }
    p6_cg_ready = 1;
    return 0;
}

// Cache entry for the key in P2_X, P2_Y (Q in P6_QP), or P6_CN when it is
// not cached (first sighting, or the cache is off).
fn p6_cache_find() -> u64 {
    if p6_cache_off == 1 {
        return P6_CN;
    }
    let c = 0;
    while c < P6_CN fuel 16 {
        if p6_cval[c] == 1 && p6_keyat(c, 0) == 1 {
            return c;
        }
        c = c + 1;
    }
    let seen = 0;
    c = 0;
    while c < P6_CN fuel 16 {
        if p6_sval[c] == 1 && p6_keyat(c, 1) == 1 {
            seen = 1;
            p6_sval[c] = 0;
        }
        c = c + 1;
    }
    let i = 0;
    if seen == 0 {
        c = p6_snext;
        p6_snext = (p6_snext + 1) & (P6_CN - 1);
        while i < 8 fuel 8 {
            p6_skey[c * 8 + i] = p6_keyw(i);
            i = i + 1;
        }
        p6_sval[c] = 1;
        return P6_CN;
    }
    p6_comb_g();
    c = p6_cnext;
    p6_cnext = (p6_cnext + 1) & (P6_CN - 1);
    p6_cval[c] = 0;
    let base = P6_CQ + 96 * c;
    ct_p6_copy(P6_CP, P6_QP);
    ct_p6_copy(P6_CP + 1, P6_QP + 1);
    ct_p6_copy(P6_CP + 2, P6_ONE);
    let k = 0;
    while k < 4 fuel 4 {
        if k > 0 {
            p6_cp_shift();
        }
        p6_odd_jac(base + 24 * k, 8, 8 * k);
        k = k + 1;
    }
    p6_batch_affine(base, 32);
    while i < 8 fuel 8 {
        p6_ckey[c * 8 + i] = p6_keyw(i);
        i = i + 1;
    }
    p6_cval[c] = 1;
    return c;
}

// wNAF of 64-bit chunk k of p2f slot a with window w into p6_naf[66 * which
// ..]: 0, or 2 * |digit| + (1 if digit < 0) at bit i (i <= 64).
@pre(which < 8 && a < P2_NS && k < 4 && w >= 1 && w <= 8)
fn p6_wnaf(which: u64, a: u64, k: u64, w: u64) -> u64 {
    let base = 66 * which;
    let i = 0;
    while i < 66 fuel 66 {
        p6_naf[base + i] = 0;
        i = i + 1;
    }
    let carry = 0;
    let bit = 0;
    // Each pass steps bit by at least 1, so it counts the passes for the fuel.
    let it = 0;
    while it < 64 && bit < 64 fuel 64 {
        it = it + 1;
        if p2_bits(a, 64 * k + bit, 1) == carry {
            bit = bit + 1;
        } else {
            // now <= w <= 8; past the end it is 64 - bit < w.
            let now = w;
            if now > 64 - bit {
                now = ((63 - bit) & 7) + 1;
            }
            let word = (p2_bits(a, 64 * k + bit, now) & 255) + carry;
            carry = (word >> (w - 1)) & 1;
            let code = word * 2;
            let full = 1 << w;
            if carry == 1 && word <= full {
                code = (full - word) * 2 + 1;
            }
            p6_naf[base + bit] = code;
            bit = bit + now;
        }
    }
    if carry == 1 {
        p6_naf[base + 64] = 2;
    }
    return 0;
}

// P6_ACC = u1 G + u2 Q with cache entry c's tables: eight wNAF streams over
// the 64-bit chunks, <= 65 doublings. Returns 1 at infinity.
@pre(u1 < P2_NS && u2 < P2_NS && c < P6_CN)
fn p6_shamir_c(u1: u64, u2: u64, c: u64) -> u64 {
    let k = 0;
    while k < 4 fuel 4 {
        p6_wnaf(k, u1, k, P2_GWIN);
        p6_wnaf(4 + k, u2, k, 5);
        k = k + 1;
    }
    let top = 0;
    let b = 0;
    while b <= 64 fuel 65 {
        let s = 0;
        while s < 8 fuel 8 {
            if p6_naf[66 * s + b] != 0 {
                top = b;
            }
            s = s + 1;
        }
        b = b + 1;
    }
    let qb = P6_CQ + 96 * c;
    if top > 64 {
        top = 64;
    }
    p6_inf = 1;
    let i = 0;
    while i <= top fuel 65 {
        b = top - i;
        if p6_inf == 0 {
            p6_dbl(P6_ACC, P6_ACC);
        }
        k = 0;
        while k < 4 fuel 4 {
            let d = p6_naf[66 * k + b];
            if d != 0 {
                let e = P6_CG + 192 * k + 3 * ((d >> 2) & 63);
                p6_madd(e, e + 1 + (d & 1));
            }
            d = p6_naf[66 * (4 + k) + b];
            if d != 0 {
                let f = qb + 24 * k + 3 * ((d >> 2) & 7);
                p6_madd(f, f + 1 + (d & 1));
            }
            k = k + 1;
        }
        i = i + 1;
    }
    return p6_inf;
}

// Big-endian 32 bytes at arena address a -> slot d.
@pre(d < P2_NS)
@span(a, 32)
fn p2_load(d: u64, a: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = a + 28 - 4 * k;
        p2f[d * 8 + k] = (load8(o) << 24) | (load8(o + 1) << 16) | (load8(o + 2) << 8) | load8(o + 3);
        k = k + 1;
    }
    return 0;
}

// ECDSA verification on slots P2_E (digest), P2_R, P2_S, P2_X, P2_Y; with
// lows = 1 Tempo's rule s <= n/2 applies first. 0 valid, 2 invalid.
fn p2_verify_slots(lows: u64) -> u64 {
    p2_nver = wadd(p2_nver, 1);
    // Tempo: s > n/2 is rejected before the backend runs.
    if lows == 1 && p2_lt(P2_NH, P2_S) == 1 {
        return 2;
    }
    if p2_iszero(P2_S) == 1 || p2_lt(P2_S, P2_N) == 0 {
        return 2;
    }
    if p2_iszero(P2_R) == 1 || p2_lt(P2_R, P2_N) == 0 {
        return 2;
    }
    // Public key: uncompressed point with coordinates < p on the curve.
    if p2_lt(P2_X, P2_P) == 0 || p2_lt(P2_Y, P2_P) == 0 {
        return 2;
    }
    let x = P6_V + 2;
    let y = P6_V + 3;
    let t1 = P6_V + 4;
    let t2 = P6_V + 5;
    p6_from32(x, P2_X);
    p6_from32(y, P2_Y);
    ct_p6_sqr(t1, y);
    ct_p6_sqr(t2, x);
    ct_p6_mul(t2, t2, x);
    ct_p6_sub(t2, t2, x);
    ct_p6_sub(t2, t2, x);
    ct_p6_sub(t2, t2, x);
    ct_p6_add(t2, t2, P6_B);
    if p6_eq(t1, t2) == 0 {
        return 2;
    }
    // e = digest mod n (a 256-bit digest is used whole for a 256-bit order).
    if p2_lt(P2_E, P2_N) == 0 {
        p2_sub(P2_E, P2_E, P2_N, P2_N);
    }
    p6_u1u2(P2_U1, P2_U2, P2_E, P2_R, P2_S);
    ct_p6_copy(P6_QP, x);
    ct_p6_copy(P6_QP + 1, y);
    ct_p6_copy(P6_QP + 2, P6_ONE);
    let c = p6_cache_find();
    let inf = 0;
    if c < P6_CN {
        inf = p6_shamir_c(P2_U1, P2_U2, c);
    } else {
        inf = p6_shamir(P2_U1, P2_U2);
    }
    if inf == 1 {
        return 2;
    }
    // x(R) mod n == r without inverting Z: X == r Z^2, or (r + n) Z^2 when
    // r + n < p (all in Montgomery form).
    let rm = P6_V + 6;
    ct_p6_sqr(t1, P6_ACC + 2);
    p6_from32(rm, P2_R);
    ct_p6_mul(t2, rm, t1);
    if p6_eq(t2, P6_ACC) == 1 {
        return 0;
    }
    if p2_lt(P2_R, P2_PMN) == 1 {
        p2_add(P2_T3, P2_R, P2_N, P2_P);
        p6_from32(rm, P2_T3);
        ct_p6_mul(t2, rm, t1);
        if p6_eq(t2, P6_ACC) == 1 {
            return 0;
        }
    }
    return 2;
}

// Node hook: 0 valid, 2 invalid (never 1: the primitive is available).
@span(hash32, 32, r32, 32, s32, 32, x32, 32, y32, 32)
fn p256_verify(hash32: u64, r32: u64, s32: u64, x32: u64, y32: u64) -> u64 {
    p2_init();
    p2_load(P2_E, hash32);
    p2_load(P2_R, r32);
    p2_load(P2_S, s32);
    p2_load(P2_X, x32);
    p2_load(P2_Y, y32);
    return p2_verify_slots(1);
}

// EIP-7951 P256VERIFY on n bytes at in_addr: 32 (and the word 1 at out_addr)
// when valid, else 0 with nothing written.
@span(in_addr, n, out_addr, 32)
fn p256_verify_precompile(in_addr: u64, n: u64, out_addr: u64) -> u64 {
    if n != 160 {
        return 0;
    }
    p2_init();
    p2_load(P2_E, in_addr);
    p2_load(P2_R, in_addr + 32);
    p2_load(P2_S, in_addr + 64);
    p2_load(P2_X, in_addr + 96);
    p2_load(P2_Y, in_addr + 128);
    if p2_verify_slots(0) != 0 {
        return 0;
    }
    let i = 0;
    while i < 31 fuel 31 {
        store8(out_addr + i, 0);
        i = i + 1;
    }
    store8(out_addr + 31, 1);
    return 32;
}
