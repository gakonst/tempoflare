// P-384 (secp384r1) ECDSA verification and SHA-384 (FIPS 180-4) in tl0, for
// the Tempo node's precompiles (pc).
//
// API (byte strings are arena addresses of big-endian bytes):
//   sha384(src, n, out48): SHA-384 of n bytes at src into 48 bytes at out48;
//     returns 0.
//   p384_verify(hash48, r48, s48, x48, y48): ECDSA over NIST P-384 of a
//     48-byte digest (e = digest mod n), signature (r, s), affine public key
//     (x, y). Returns 0 valid, 2 invalid. No low-s rule (high-s accepted).
//     Rejects r or s == 0 or >= n, x or y >= p, a key not on the curve (the
//     point at infinity has no affine encoding: (0, 0) is not on the curve),
//     R = u1 G + u2 Q at infinity, and x(R) mod n != r. Valid results are
//     memoized (the cache below); p384_verify_nc is the same without it.
//
// Representation: a slot of the limb pool p384v is six 64-bit limbs,
// little-endian, fully reduced. Field elements mod p and scalars mod n are
// multiplied in Montgomery form (R = 2^384) by straight-line product-scanning
// code with the reduction interleaved (p384_fmul_tl, p384_fsqr_tl,
// p384_nmul_tl: the compiler's wmul / mulhi / adc / sbb / carry), or by the
// mulx / adcx / adox kernels node/pc_p384_jit.tl generates when the CPU has
// BMI2 and ADX (link it after this file), which also generates the point
// doubling and additions on P384_ACC and a binary inversion. Public data
// only, so everything is variable-time.
//
// u1 G + u2 Q, for a key seen once: interleaved wNAF (p384_mul2), width 7
// for G over the odd multiples 1G..63G (affine, from the split table
// below: mixed additions), width 5 for Q over 1Q..15Q (Jacobian, per call),
// 384 doublings. For a key seen before (p384_ktab): the key's split table,
// built on its second verification (P384_NK of them, keyed by all 96 key
// bytes, the oldest replaced): for i = 0..7 the odd multiples of
// 2^(49 i) Q up to 31 (affine), so the digit of u2's width-6 wNAF at bit
// 49 i + j is added from part i at doubling j and the whole sum takes 48
// doublings (p384_mul2t); G's split table (odd multiples up to 63, built by
// p384_init) does the same for u1. A Nitro attestation's certificate keys
// and its enclave's signing key repeat across transactions.
// s^-1 by the generated binary inversion, else s^(n-2) by 4-bit windows.
//
// Cache: ECDSA verification is a pure function of its 240 input bytes, and
// a Nitro attestation's certificate chain repeats across transactions, so
// p384_verify keeps the inputs of up to P384_CN valid verifications (direct
// mapped by a hash of the inputs, every byte compared on a hit, the newest
// valid one replacing the entry). Invalid results are not cached, so a hit
// can only ever return 0 for inputs that verified before. Gas is charged by
// the callers' schedules, never by this file.
//
// The 32-bit-limb engine this replaced agreed with it on every case of the
// differential test (tests/node/pc/p384.sh), whose verdicts are frozen.
//
// Names are prefixed p384_ / P384_ / s384_ / S384_ (plus sha384) so the file
// concatenates with rt.tl and the rest of the node.

@deterministic;

// Constant slots.
const P384_P = 0;
const P384_N = 1;
const P384_ZERO = 2;
const P384_ONEM = 3;   // 1, Montgomery mod p
const P384_R2P = 4;    // R^2 mod p
const P384_R2N = 5;    // R^2 mod n
const P384_BM = 6;     // b, Montgomery
const P384_ONENM = 7;  // 1, Montgomery mod n
const P384_PMN = 8;    // p - n
const P384_NM2 = 9;    // n - 2
const P384_PM2 = 10;   // p - 2
const P384_GX = 11;    // G, Montgomery
const P384_GY = 12;
const P384_PH = 13;    // (p + 1) / 2
const P384_NH = 14;    // (n + 1) / 2

// Verification slots.
const P384_E = 16;
const P384_R = 17;
const P384_S = 18;
const P384_X = 19;
const P384_Y = 20;
const P384_W = 21;
const P384_U1 = 22;
const P384_U2 = 23;
const P384_T1 = 24;
const P384_T2 = 25;
const P384_T3 = 26;
const P384_XM = 27;
const P384_YM = 28;
const P384_PWA = 29;   // p384_pow's accumulator

// Points: three consecutive slots X, Y, Z (Jacobian, Montgomery); Z = 0 is
// infinity.
const P384_PT = 32;    // point-op temporaries 32..55 (also the generated routines')
const P384_NEG = 56;   // -Y of a table point (negative wNAF digit)
const P384_JW = 57;    // the generated routines' argument word
const P384_ACC = 60;
const P384_QTAB = 64;  // (2 j + 1) Q at P384_QTAB + 3 j, j = 0..7 (64..87)
const P384_Q2 = 88;    // 2Q
const P384_POW = 96;   // p384_pow's window table 96..111
// 112..319 free; 320..399 for drivers
const P384_GT = 400;   // G's split table (p384_btab, n = 32): (2 j + 1) 2^(49 i) G at P384_GT + 64 i + 2 j (400..911)
const P384_BJ = 912;   // p384_btab: Jacobian points at P384_BJ + 3 k, k < 256 (912..1679)
const P384_BC = 1680;  // p384_btab: prefix products of their Z (1680..1935)
const P384_BB = 1936;  // p384_btab: 2^(49 i) of its point, then twice that (1936..1941)
const P384_KT = 1944;  // key e's split table (n = 16) at P384_KT + 256 e
const P384_NK = 32;    // key tables
const P384_NSLOT = 10136;  // P384_KT + 256 P384_NK
const P384_NSLOT1 = 10135; // P384_NSLOT1 (two-slot values below it)
const P384_NSLOT2 = 10134; // P384_NSLOT2 (points below it)

// p384v_at: laid out right before p384v (zeroed vars follow declaration
// order, 8-aligned), so p384v starts at bufaddr(p384v_at) + 8 (checked by
// p384_jit_init).
var p384v_at: [u8; 8];
var p384v: [u64; 60816];   // P384_NSLOT slots
var p384_ready: u64;
var p384_nver: u64;
// Entries of the generated code (node/pc_p384_jit.tl), 0 while the tl0
// bodies run; p384_nojit = 1 before the first verify keeps them off.
var p384j_mul: u64;
var p384j_nmul: u64;
var p384j_add: u64;
var p384j_sub: u64;
var p384j_sqr: u64;
var p384j_dbl: u64;
var p384j_madd: u64;
var p384j_maddn: u64;
var p384j_jadd: u64;
var p384j_jaddn: u64;
var p384j_binvp: u64;
var p384j_binvn: u64;
var p384_nojit: u64;
// wNAF digits ((|d| << 1) | negative, 0 for none) of u1 at 0.., u2 at 400..
var p384_naf: [u64; 800];

var p384_inf: u64;     // P384_ACC is at infinity
// Key tables (p384_ktab): key e's x, y (plain words) at p384_kk[12 e..],
// p384_kok[e] = 1 once its table is built; p384_notab = 1 keeps them off.
var p384_kk: [u64; 384];
var p384_kok: [u64; 32];
var p384_knext: u64;
var p384_seen: [u64; 64];
var p384_notab: u64;
var p384_ntab: u64;    // verifications through a key table
var p384_nbuild: u64;  // key tables built
var p384_nfb: u64;     // generated additions that hit equal x

// The cache (see the header): entry e holds its 30 input words at
// p384_ck[30 e..], p384_cv[e] = 1 once filled.
const P384_CN = 256;
var p384_ck: [u64; 7680];
var p384_cv: [u64; 256];
var p384_cw: [u64; 30];
var p384_nhit: u64;

var s384k: [u64; 80];
var s384h: [u64; 8];
var s384w: [u64; 80];
var s384blk: [u8; 128];
var s384_ready: u64;

const P384_P0 = 0xffffffff;
const P384_P1 = 0xffffffff00000000;
const P384_P2 = 0xfffffffffffffffe;
const P384_P3 = 0xffffffffffffffff;
const P384_P4 = 0xffffffffffffffff;
const P384_P5 = 0xffffffffffffffff;
const P384_P_N0 = 0x100000001;
const P384_N0 = 0xecec196accc52973;
const P384_N1 = 0x581a0db248b0a77a;
const P384_N2 = 0xc7634d81f4372ddf;
const P384_N3 = 0xffffffffffffffff;
const P384_N4 = 0xffffffffffffffff;
const P384_N5 = 0xffffffffffffffff;
const P384_N_N0 = 0x6ed46089e88fdc45;

// d = a b / 2^384 mod p (Montgomery, product scanning with the reduction
// interleaved; a, b < p; d may alias a or b).
@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn p384_fmul_tl(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * 6;
    let a0 = p384v[ao + 0];
    let a1 = p384v[ao + 1];
    let a2 = p384v[ao + 2];
    let a3 = p384v[ao + 3];
    let a4 = p384v[ao + 4];
    let a5 = p384v[ao + 5];
    let bo = b * 6;
    let b0 = p384v[bo + 0];
    let b1 = p384v[bo + 1];
    let b2 = p384v[bo + 2];
    let b3 = p384v[bo + 3];
    let b4 = p384v[bo + 4];
    let b5 = p384v[bo + 5];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = 0;
    let hi = 0;
    let m0 = 0;
    let m1 = 0;
    let m2 = 0;
    let m3 = 0;
    let m4 = 0;
    let m5 = 0;
    // column 0
    lo = wmul(a0, b0);
    hi = mulhi(a0, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m0 = wmul(c0, P384_P_N0);
    lo = wmul(m0, P384_P0);
    hi = mulhi(m0, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 1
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
    lo = wmul(m0, P384_P1);
    hi = mulhi(m0, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m1 = wmul(c0, P384_P_N0);
    lo = wmul(m1, P384_P0);
    hi = mulhi(m1, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 2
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
    lo = wmul(m0, P384_P2);
    hi = mulhi(m0, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P1);
    hi = mulhi(m1, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m2 = wmul(c0, P384_P_N0);
    lo = wmul(m2, P384_P0);
    hi = mulhi(m2, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 3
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
    lo = wmul(m0, P384_P3);
    hi = mulhi(m0, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P2);
    hi = mulhi(m1, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P1);
    hi = mulhi(m2, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m3 = wmul(c0, P384_P_N0);
    lo = wmul(m3, P384_P0);
    hi = mulhi(m3, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 4
    lo = wmul(a0, b4);
    hi = mulhi(a0, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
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
    lo = wmul(a4, b0);
    hi = mulhi(a4, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_P4);
    hi = mulhi(m0, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P3);
    hi = mulhi(m1, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P2);
    hi = mulhi(m2, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P1);
    hi = mulhi(m3, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m4 = wmul(c0, P384_P_N0);
    lo = wmul(m4, P384_P0);
    hi = mulhi(m4, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 5
    lo = wmul(a0, b5);
    hi = mulhi(a0, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b4);
    hi = mulhi(a1, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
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
    lo = wmul(a4, b1);
    hi = mulhi(a4, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b0);
    hi = mulhi(a5, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_P5);
    hi = mulhi(m0, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P4);
    hi = mulhi(m1, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P3);
    hi = mulhi(m2, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P2);
    hi = mulhi(m3, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P1);
    hi = mulhi(m4, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m5 = wmul(c0, P384_P_N0);
    lo = wmul(m5, P384_P0);
    hi = mulhi(m5, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 6
    lo = wmul(a1, b5);
    hi = mulhi(a1, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b4);
    hi = mulhi(a2, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b3);
    hi = mulhi(a3, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a4, b2);
    hi = mulhi(a4, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b1);
    hi = mulhi(a5, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P5);
    hi = mulhi(m1, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P4);
    hi = mulhi(m2, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P3);
    hi = mulhi(m3, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P2);
    hi = mulhi(m4, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P1);
    hi = mulhi(m5, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 7
    lo = wmul(a2, b5);
    hi = mulhi(a2, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b4);
    hi = mulhi(a3, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a4, b3);
    hi = mulhi(a4, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b2);
    hi = mulhi(a5, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P5);
    hi = mulhi(m2, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P4);
    hi = mulhi(m3, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P3);
    hi = mulhi(m4, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P2);
    hi = mulhi(m5, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 8
    lo = wmul(a3, b5);
    hi = mulhi(a3, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a4, b4);
    hi = mulhi(a4, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b3);
    hi = mulhi(a5, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P5);
    hi = mulhi(m3, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P4);
    hi = mulhi(m4, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P3);
    hi = mulhi(m5, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 9
    lo = wmul(a4, b5);
    hi = mulhi(a4, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b4);
    hi = mulhi(a5, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P5);
    hi = mulhi(m4, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P4);
    hi = mulhi(m5, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 10
    lo = wmul(a5, b5);
    hi = mulhi(a5, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P5);
    hi = mulhi(m5, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r5 = c0;
    // r6 = c1 (< 2): subtract the modulus once unless that borrows
    let s0 = sbb(r0, P384_P0, 0);
    let s1 = sbb(r1, P384_P1, carry());
    let s2 = sbb(r2, P384_P2, carry());
    let s3 = sbb(r3, P384_P3, carry());
    let s4 = sbb(r4, P384_P4, carry());
    let s5 = sbb(r5, P384_P5, carry());
    let bw = sbb(c1, 0, carry());
    let k = wsub(0, carry());
    let dd = d * 6;
    p384v[dd + 0] = (r0 & k) | (s0 & not(k));
    p384v[dd + 1] = (r1 & k) | (s1 & not(k));
    p384v[dd + 2] = (r2 & k) | (s2 & not(k));
    p384v[dd + 3] = (r3 & k) | (s3 & not(k));
    p384v[dd + 4] = (r4 & k) | (s4 & not(k));
    p384v[dd + 5] = (r5 & k) | (s5 & not(k));
    return 0;
}

// d = a^2 / 2^384 mod p (a < p).
@pre(d < P384_NSLOT && a < P384_NSLOT) fn p384_fsqr_tl(d: u64, a: u64) -> u64 {
    let ao = a * 6;
    let a0 = p384v[ao + 0];
    let a1 = p384v[ao + 1];
    let a2 = p384v[ao + 2];
    let a3 = p384v[ao + 3];
    let a4 = p384v[ao + 4];
    let a5 = p384v[ao + 5];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = 0;
    let hi = 0;
    let m0 = 0;
    let m1 = 0;
    let m2 = 0;
    let m3 = 0;
    let m4 = 0;
    let m5 = 0;
    // column 0
    lo = wmul(a0, a0);
    hi = mulhi(a0, a0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m0 = wmul(c0, P384_P_N0);
    lo = wmul(m0, P384_P0);
    hi = mulhi(m0, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 1
    lo = wmul(a0, a1);
    hi = mulhi(a0, a1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_P1);
    hi = mulhi(m0, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m1 = wmul(c0, P384_P_N0);
    lo = wmul(m1, P384_P0);
    hi = mulhi(m1, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 2
    lo = wmul(a0, a2);
    hi = mulhi(a0, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, a1);
    hi = mulhi(a1, a1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_P2);
    hi = mulhi(m0, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P1);
    hi = mulhi(m1, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m2 = wmul(c0, P384_P_N0);
    lo = wmul(m2, P384_P0);
    hi = mulhi(m2, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 3
    lo = wmul(a0, a3);
    hi = mulhi(a0, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, a2);
    hi = mulhi(a1, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_P3);
    hi = mulhi(m0, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P2);
    hi = mulhi(m1, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P1);
    hi = mulhi(m2, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m3 = wmul(c0, P384_P_N0);
    lo = wmul(m3, P384_P0);
    hi = mulhi(m3, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 4
    lo = wmul(a0, a4);
    hi = mulhi(a0, a4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, a3);
    hi = mulhi(a1, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, a2);
    hi = mulhi(a2, a2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_P4);
    hi = mulhi(m0, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P3);
    hi = mulhi(m1, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P2);
    hi = mulhi(m2, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P1);
    hi = mulhi(m3, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m4 = wmul(c0, P384_P_N0);
    lo = wmul(m4, P384_P0);
    hi = mulhi(m4, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 5
    lo = wmul(a0, a5);
    hi = mulhi(a0, a5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, a4);
    hi = mulhi(a1, a4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, a3);
    hi = mulhi(a2, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_P5);
    hi = mulhi(m0, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P4);
    hi = mulhi(m1, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P3);
    hi = mulhi(m2, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P2);
    hi = mulhi(m3, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P1);
    hi = mulhi(m4, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m5 = wmul(c0, P384_P_N0);
    lo = wmul(m5, P384_P0);
    hi = mulhi(m5, P384_P0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 6
    lo = wmul(a1, a5);
    hi = mulhi(a1, a5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, a4);
    hi = mulhi(a2, a4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, a3);
    hi = mulhi(a3, a3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_P5);
    hi = mulhi(m1, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P4);
    hi = mulhi(m2, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P3);
    hi = mulhi(m3, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P2);
    hi = mulhi(m4, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P1);
    hi = mulhi(m5, P384_P1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 7
    lo = wmul(a2, a5);
    hi = mulhi(a2, a5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, a4);
    hi = mulhi(a3, a4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_P5);
    hi = mulhi(m2, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P4);
    hi = mulhi(m3, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P3);
    hi = mulhi(m4, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P2);
    hi = mulhi(m5, P384_P2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 8
    lo = wmul(a3, a5);
    hi = mulhi(a3, a5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a4, a4);
    hi = mulhi(a4, a4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_P5);
    hi = mulhi(m3, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P4);
    hi = mulhi(m4, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P3);
    hi = mulhi(m5, P384_P3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 9
    lo = wmul(a4, a5);
    hi = mulhi(a4, a5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_P5);
    hi = mulhi(m4, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P4);
    hi = mulhi(m5, P384_P4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 10
    lo = wmul(a5, a5);
    hi = mulhi(a5, a5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_P5);
    hi = mulhi(m5, P384_P5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r5 = c0;
    // r6 = c1 (< 2): subtract the modulus once unless that borrows
    let s0 = sbb(r0, P384_P0, 0);
    let s1 = sbb(r1, P384_P1, carry());
    let s2 = sbb(r2, P384_P2, carry());
    let s3 = sbb(r3, P384_P3, carry());
    let s4 = sbb(r4, P384_P4, carry());
    let s5 = sbb(r5, P384_P5, carry());
    let bw = sbb(c1, 0, carry());
    let k = wsub(0, carry());
    let dd = d * 6;
    p384v[dd + 0] = (r0 & k) | (s0 & not(k));
    p384v[dd + 1] = (r1 & k) | (s1 & not(k));
    p384v[dd + 2] = (r2 & k) | (s2 & not(k));
    p384v[dd + 3] = (r3 & k) | (s3 & not(k));
    p384v[dd + 4] = (r4 & k) | (s4 & not(k));
    p384v[dd + 5] = (r5 & k) | (s5 & not(k));
    return 0;
}

// d = a b / 2^384 mod n (a, b < n).
@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn p384_nmul_tl(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * 6;
    let a0 = p384v[ao + 0];
    let a1 = p384v[ao + 1];
    let a2 = p384v[ao + 2];
    let a3 = p384v[ao + 3];
    let a4 = p384v[ao + 4];
    let a5 = p384v[ao + 5];
    let bo = b * 6;
    let b0 = p384v[bo + 0];
    let b1 = p384v[bo + 1];
    let b2 = p384v[bo + 2];
    let b3 = p384v[bo + 3];
    let b4 = p384v[bo + 4];
    let b5 = p384v[bo + 5];
    let c0 = 0;
    let c1 = 0;
    let c2 = 0;
    let lo = 0;
    let hi = 0;
    let m0 = 0;
    let m1 = 0;
    let m2 = 0;
    let m3 = 0;
    let m4 = 0;
    let m5 = 0;
    // column 0
    lo = wmul(a0, b0);
    hi = mulhi(a0, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m0 = wmul(c0, P384_N_N0);
    lo = wmul(m0, P384_N0);
    hi = mulhi(m0, P384_N0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 1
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
    lo = wmul(m0, P384_N1);
    hi = mulhi(m0, P384_N1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m1 = wmul(c0, P384_N_N0);
    lo = wmul(m1, P384_N0);
    hi = mulhi(m1, P384_N0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 2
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
    lo = wmul(m0, P384_N2);
    hi = mulhi(m0, P384_N2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_N1);
    hi = mulhi(m1, P384_N1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m2 = wmul(c0, P384_N_N0);
    lo = wmul(m2, P384_N0);
    hi = mulhi(m2, P384_N0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 3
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
    lo = wmul(m0, P384_N3);
    hi = mulhi(m0, P384_N3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_N2);
    hi = mulhi(m1, P384_N2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_N1);
    hi = mulhi(m2, P384_N1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m3 = wmul(c0, P384_N_N0);
    lo = wmul(m3, P384_N0);
    hi = mulhi(m3, P384_N0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 4
    lo = wmul(a0, b4);
    hi = mulhi(a0, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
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
    lo = wmul(a4, b0);
    hi = mulhi(a4, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_N4);
    hi = mulhi(m0, P384_N4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_N3);
    hi = mulhi(m1, P384_N3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_N2);
    hi = mulhi(m2, P384_N2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_N1);
    hi = mulhi(m3, P384_N1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m4 = wmul(c0, P384_N_N0);
    lo = wmul(m4, P384_N0);
    hi = mulhi(m4, P384_N0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 5
    lo = wmul(a0, b5);
    hi = mulhi(a0, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a1, b4);
    hi = mulhi(a1, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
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
    lo = wmul(a4, b1);
    hi = mulhi(a4, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b0);
    hi = mulhi(a5, b0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m0, P384_N5);
    hi = mulhi(m0, P384_N5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_N4);
    hi = mulhi(m1, P384_N4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_N3);
    hi = mulhi(m2, P384_N3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_N2);
    hi = mulhi(m3, P384_N2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_N1);
    hi = mulhi(m4, P384_N1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    m5 = wmul(c0, P384_N_N0);
    lo = wmul(m5, P384_N0);
    hi = mulhi(m5, P384_N0);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 6
    lo = wmul(a1, b5);
    hi = mulhi(a1, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a2, b4);
    hi = mulhi(a2, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b3);
    hi = mulhi(a3, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a4, b2);
    hi = mulhi(a4, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b1);
    hi = mulhi(a5, b1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m1, P384_N5);
    hi = mulhi(m1, P384_N5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_N4);
    hi = mulhi(m2, P384_N4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_N3);
    hi = mulhi(m3, P384_N3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_N2);
    hi = mulhi(m4, P384_N2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_N1);
    hi = mulhi(m5, P384_N1);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r0 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 7
    lo = wmul(a2, b5);
    hi = mulhi(a2, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a3, b4);
    hi = mulhi(a3, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a4, b3);
    hi = mulhi(a4, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b2);
    hi = mulhi(a5, b2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m2, P384_N5);
    hi = mulhi(m2, P384_N5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_N4);
    hi = mulhi(m3, P384_N4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_N3);
    hi = mulhi(m4, P384_N3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_N2);
    hi = mulhi(m5, P384_N2);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r1 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 8
    lo = wmul(a3, b5);
    hi = mulhi(a3, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a4, b4);
    hi = mulhi(a4, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b3);
    hi = mulhi(a5, b3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m3, P384_N5);
    hi = mulhi(m3, P384_N5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_N4);
    hi = mulhi(m4, P384_N4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_N3);
    hi = mulhi(m5, P384_N3);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r2 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 9
    lo = wmul(a4, b5);
    hi = mulhi(a4, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(a5, b4);
    hi = mulhi(a5, b4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m4, P384_N5);
    hi = mulhi(m4, P384_N5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_N4);
    hi = mulhi(m5, P384_N4);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r3 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    // column 10
    lo = wmul(a5, b5);
    hi = mulhi(a5, b5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    lo = wmul(m5, P384_N5);
    hi = mulhi(m5, P384_N5);
    c0 = adc(c0, lo, 0);
    c1 = adc(c1, hi, carry());
    c2 = wadd(c2, carry());
    let r4 = c0;
    c0 = c1;
    c1 = c2;
    c2 = 0;
    let r5 = c0;
    // r6 = c1 (< 2): subtract the modulus once unless that borrows
    let s0 = sbb(r0, P384_N0, 0);
    let s1 = sbb(r1, P384_N1, carry());
    let s2 = sbb(r2, P384_N2, carry());
    let s3 = sbb(r3, P384_N3, carry());
    let s4 = sbb(r4, P384_N4, carry());
    let s5 = sbb(r5, P384_N5, carry());
    let bw = sbb(c1, 0, carry());
    let k = wsub(0, carry());
    let dd = d * 6;
    p384v[dd + 0] = (r0 & k) | (s0 & not(k));
    p384v[dd + 1] = (r1 & k) | (s1 & not(k));
    p384v[dd + 2] = (r2 & k) | (s2 & not(k));
    p384v[dd + 3] = (r3 & k) | (s3 & not(k));
    p384v[dd + 4] = (r4 & k) | (s4 & not(k));
    p384v[dd + 5] = (r5 & k) | (s5 & not(k));
    return 0;
}

// The dispatching slot functions: the generated kernels of
// node/pc_p384_jit.tl when p384_jit_init turned them on, else the tl0 bodies.
@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn p384_fmul(d: u64, a: u64, b: u64) -> u64 {
    if p384j_mul != 0 {
        rt_call2(p384j_mul, d, a | (b << 16));
        return 0;
    }
    return p384_fmul_tl(d, a, b);
}

@pre(d < P384_NSLOT && a < P384_NSLOT) fn p384_fsqr(d: u64, a: u64) -> u64 {
    if p384j_sqr != 0 {
        rt_call2(p384j_sqr, d, a | (a << 16));
        return 0;
    }
    return p384_fsqr_tl(d, a);
}

@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn p384_nmul(d: u64, a: u64, b: u64) -> u64 {
    if p384j_nmul != 0 {
        rt_call2(p384j_nmul, d, a | (b << 16));
        return 0;
    }
    return p384_nmul_tl(d, a, b);
}

@total @pre(d < P384_NSLOT) fn p384_set(d: u64, l0: u64, l1: u64, l2: u64, l3: u64, l4: u64, l5: u64) -> u64 {
    let o = d * 6;
    p384v[o] = l0;
    p384v[o + 1] = l1;
    p384v[o + 2] = l2;
    p384v[o + 3] = l3;
    p384v[o + 4] = l4;
    p384v[o + 5] = l5;
    return 0;
}

@total fn p384_consts() -> u64 {
    p384_set(P384_P, 0xffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(P384_N, 0xecec196accc52973, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(P384_ZERO, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0);
    p384_set(P384_ONEM, 0xffffffff00000001, 0xffffffff, 0x1, 0x0, 0x0, 0x0);
    p384_set(P384_R2P, 0xfffffffe00000001, 0x200000000, 0xfffffffe00000000, 0x200000000, 0x1, 0x0);
    p384_set(P384_R2N, 0x2d319b2419b409a9, 0xff3d81e5df1aa419, 0xbc3e483afcb82947, 0xd40d49174aab1cc5, 0x3fb05b7a28266895, 0xc84ee012b39bf21);
    p384_set(P384_BM, 0x81188719d412dcc, 0xf729add87a4c32ec, 0x77f2209b1920022e, 0xe3374bee94938ae2, 0xb62b21f41f022094, 0xcd08114b604fbff9);
    p384_set(P384_ONENM, 0x1313e695333ad68d, 0xa7e5f24db74f5885, 0x389cb27e0bc8d220, 0x0, 0x0, 0x0);
    p384_set(P384_PMN, 0x1313e696333ad68c, 0xa7e5f24cb74f5885, 0x389cb27e0bc8d21f, 0x0, 0x0, 0x0);
    p384_set(P384_NM2, 0xecec196accc52971, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(P384_PM2, 0xfffffffd, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff);
    p384_set(P384_GX, 0x3dd0756649c0b528, 0x20e378e2a0d6ce38, 0x879c3afc541b4d6e, 0x6454868459a30eff, 0x812ff723614ede2b, 0x4d3aadc2299e1513);
    p384_set(P384_GY, 0x23043dad4b03a4fe, 0xa1bfa8bf7bb4a9ac, 0x8bade7562e83b050, 0xc6c3521968f4ffd9, 0xdd8002263969a840, 0x2b78abc25a15c5e9);
    // (p + 1) / 2 and (n + 1) / 2 (the binary inversion's halving)
    p384_set(P384_PH, 0x80000000, 0x7fffffff80000000, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff);
    p384_set(P384_NH, 0x76760cb5666294ba, 0xac0d06d9245853bd, 0xe3b1a6c0fa1b96ef, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff);
    return 0;
}

// ---- limb helpers ----

@pre(d < P384_NSLOT && a < P384_NSLOT) fn p384_copy(d: u64, a: u64) -> u64 {
    let o = d * 6;
    let s = a * 6;
    p384v[o] = p384v[s];
    p384v[o + 1] = p384v[s + 1];
    p384v[o + 2] = p384v[s + 2];
    p384v[o + 3] = p384v[s + 3];
    p384v[o + 4] = p384v[s + 4];
    p384v[o + 5] = p384v[s + 5];
    return 0;
}

@pre(a < P384_NSLOT) fn p384_iszero(a: u64) -> u64 {
    let o = a * 6;
    if (p384v[o] | p384v[o + 1] | p384v[o + 2] | p384v[o + 3] | p384v[o + 4] | p384v[o + 5]) == 0 {
        return 1;
    }
    return 0;
}

@total @pre(a <= 25 && b <= 60) fn p384_eq(a: u64, b: u64) -> u64 {
    let o = a * 6;
    let q = b * 6;
    let x = (p384v[o] ^ p384v[q]) | (p384v[o + 1] ^ p384v[q + 1]) | (p384v[o + 2] ^ p384v[q + 2]);
    x = x | (p384v[o + 3] ^ p384v[q + 3]) | (p384v[o + 4] ^ p384v[q + 4]) | (p384v[o + 5] ^ p384v[q + 5]);
    if x == 0 {
        return 1;
    }
    return 0;
}

// 1 if a < b as 384-bit integers.
@pre(a < P384_NSLOT && b < P384_NSLOT) fn p384_lt(a: u64, b: u64) -> u64 {
    let i = 6;
    while i > 0 fuel 6 {
        i = i - 1;
        let x = p384v[a * 6 + i];
        let y = p384v[b * 6 + i];
        if x < y {
            return 1;
        }
        if x > y {
            return 0;
        }
    }
    return 0;
}

// d = a - b as integers (a >= b).
@total @pre(d <= 16 && a <= 16 && b <= 1) fn p384_subi(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * 6;
    let a0 = p384v[ao];
    let a1 = p384v[ao + 1];
    let a2 = p384v[ao + 2];
    let a3 = p384v[ao + 3];
    let a4 = p384v[ao + 4];
    let a5 = p384v[ao + 5];
    let bo = b * 6;
    let b0 = p384v[bo];
    let b1 = p384v[bo + 1];
    let b2 = p384v[bo + 2];
    let b3 = p384v[bo + 3];
    let b4 = p384v[bo + 4];
    let b5 = p384v[bo + 5];
    let r0 = sbb(a0, b0, 0);
    let r1 = sbb(a1, b1, carry());
    let r2 = sbb(a2, b2, carry());
    let r3 = sbb(a3, b3, carry());
    let r4 = sbb(a4, b4, carry());
    let r5 = sbb(a5, b5, carry());
    let dd = d * 6;
    p384v[dd] = r0;
    p384v[dd + 1] = r1;
    p384v[dd + 2] = r2;
    p384v[dd + 3] = r3;
    p384v[dd + 4] = r4;
    p384v[dd + 5] = r5;
    return 0;
}

// d = a + b mod p (a, b < p); d may alias a or b.
@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) @total fn p384_fadd_tl(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * 6;
    let a0 = p384v[ao];
    let a1 = p384v[ao + 1];
    let a2 = p384v[ao + 2];
    let a3 = p384v[ao + 3];
    let a4 = p384v[ao + 4];
    let a5 = p384v[ao + 5];
    let bo = b * 6;
    let b0 = p384v[bo];
    let b1 = p384v[bo + 1];
    let b2 = p384v[bo + 2];
    let b3 = p384v[bo + 3];
    let b4 = p384v[bo + 4];
    let b5 = p384v[bo + 5];
    let r0 = adc(a0, b0, 0);
    let r1 = adc(a1, b1, carry());
    let r2 = adc(a2, b2, carry());
    let r3 = adc(a3, b3, carry());
    let r4 = adc(a4, b4, carry());
    let r5 = adc(a5, b5, carry());
    let cy = carry();
    let s0 = sbb(r0, P384_P0, 0);
    let s1 = sbb(r1, P384_P1, carry());
    let s2 = sbb(r2, P384_P2, carry());
    let s3 = sbb(r3, P384_P3, carry());
    let s4 = sbb(r4, P384_P4, carry());
    let s5 = sbb(r5, P384_P5, carry());
    let bw = sbb(cy, 0, carry());
    let k = wsub(0, carry());
    let dd = d * 6;
    p384v[dd] = (r0 & k) | (s0 & not(k));
    p384v[dd + 1] = (r1 & k) | (s1 & not(k));
    p384v[dd + 2] = (r2 & k) | (s2 & not(k));
    p384v[dd + 3] = (r3 & k) | (s3 & not(k));
    p384v[dd + 4] = (r4 & k) | (s4 & not(k));
    p384v[dd + 5] = (r5 & k) | (s5 & not(k));
    return 0;
}

// d = a - b mod p (a, b < p); d may alias a or b.
@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn p384_fsub_tl(d: u64, a: u64, b: u64) -> u64 {
    let ao = a * 6;
    let a0 = p384v[ao];
    let a1 = p384v[ao + 1];
    let a2 = p384v[ao + 2];
    let a3 = p384v[ao + 3];
    let a4 = p384v[ao + 4];
    let a5 = p384v[ao + 5];
    let bo = b * 6;
    let b0 = p384v[bo];
    let b1 = p384v[bo + 1];
    let b2 = p384v[bo + 2];
    let b3 = p384v[bo + 3];
    let b4 = p384v[bo + 4];
    let b5 = p384v[bo + 5];
    let r0 = sbb(a0, b0, 0);
    let r1 = sbb(a1, b1, carry());
    let r2 = sbb(a2, b2, carry());
    let r3 = sbb(a3, b3, carry());
    let r4 = sbb(a4, b4, carry());
    let r5 = sbb(a5, b5, carry());
    let k = wsub(0, carry());
    let dd = d * 6;
    p384v[dd] = adc(r0, P384_P0 & k, 0);
    p384v[dd + 1] = adc(r1, P384_P1 & k, carry());
    p384v[dd + 2] = adc(r2, P384_P2 & k, carry());
    p384v[dd + 3] = adc(r3, P384_P3 & k, carry());
    p384v[dd + 4] = adc(r4, P384_P4 & k, carry());
    p384v[dd + 5] = adc(r5, P384_P5 & k, carry());
    return 0;
}

@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn p384_fadd(d: u64, a: u64, b: u64) -> u64 {
    if p384j_add != 0 {
        rt_call2(p384j_add, d, a | (b << 16));
        return 0;
    }
    return p384_fadd_tl(d, a, b);
}

@pre(d < P384_NSLOT && a < P384_NSLOT && b < P384_NSLOT) fn p384_fsub(d: u64, a: u64, b: u64) -> u64 {
    if p384j_sub != 0 {
        rt_call2(p384j_sub, d, a | (b << 16));
        return 0;
    }
    return p384_fsub_tl(d, a, b);
}

// The 4-bit window k (bits 4k..4k+3) of slot a.
@pre(a < P384_NSLOT && k < 96) fn p384_nib(a: u64, k: u64) -> u64 {
    return (p384v[a * 6 + (k >> 4)] >> ((k & 15) * 4)) & 15;
}

// d = a^e, a and d Montgomery mod n when mn = 1, else mod p; e a plain slot.
// 4-bit fixed windows over P384_POW..P384_POW + 15 (d may alias a).
fn p384_pow(d: u64, a: u64, e: u64, mn: u64) -> u64 {
    let t = P384_POW;
    if mn == 1 {
        p384_copy(t, P384_ONENM);
    } else {
        p384_copy(t, P384_ONEM);
    }
    p384_copy(t + 1, a);
    let j = 2;
    while j < 16 fuel 14 {
        if mn == 1 {
            p384_nmul(t + j, t + j - 1, t + 1);
        } else {
            p384_fmul(t + j, t + j - 1, t + 1);
        }
        j = j + 1;
    }
    let acc = P384_PWA;
    p384_copy(acc, t + p384_nib(e, 95));
    let k = 95;
    while k > 0 fuel 95 {
        k = k - 1;
        let dg = p384_nib(e, k);
        if mn == 1 {
            p384_nmul(acc, acc, acc);
            p384_nmul(acc, acc, acc);
            p384_nmul(acc, acc, acc);
            p384_nmul(acc, acc, acc);
            if dg != 0 {
                p384_nmul(acc, acc, t + dg);
            }
        } else {
            p384_fsqr(acc, acc);
            p384_fsqr(acc, acc);
            p384_fsqr(acc, acc);
            p384_fsqr(acc, acc);
            if dg != 0 {
                p384_fmul(acc, acc, t + dg);
            }
        }
    }
    p384_copy(d, acc);
    return 0;
}

// ---- points on y^2 = x^3 - 3x + b ----

@pre(q < P384_NSLOT2) fn p384_pt_inf(q: u64) -> u64 {
    p384_copy(q, P384_ONEM);
    p384_copy(q + 1, P384_ONEM);
    p384_copy(q + 2, P384_ZERO);
    return 0;
}

// q = 2p (dbl-2001-b, a = -3); q may alias p. Infinity stays infinity
// (Z3 = 2 Y Z); P-384 has prime order, so no point has Y = 0.
@pre(q < P384_NSLOT2 && p < P384_NSLOT2) fn p384_pt_dbl(q: u64, p: u64) -> u64 {
    let delta = P384_PT;
    let gamma = P384_PT + 1;
    let beta = P384_PT + 2;
    let alpha = P384_PT + 3;
    let t = P384_PT + 4;
    let u = P384_PT + 5;
    p384_fsqr(delta, p + 2);
    p384_fsqr(gamma, p + 1);
    p384_fmul(beta, p, gamma);
    p384_fsub(t, p, delta);
    p384_fadd(u, p, delta);
    p384_fmul(t, t, u);
    p384_fadd(alpha, t, t);
    p384_fadd(alpha, alpha, t);
    // Z3 = (Y + Z)^2 - gamma - delta
    p384_fadd(t, p + 1, p + 2);
    p384_fsqr(t, t);
    p384_fsub(t, t, gamma);
    p384_fsub(q + 2, t, delta);
    // X3 = alpha^2 - 8 beta
    p384_fadd(beta, beta, beta);
    p384_fadd(beta, beta, beta);
    p384_fsqr(t, alpha);
    p384_fsub(t, t, beta);
    p384_fsub(q, t, beta);
    // Y3 = alpha (4 beta - X3) - 8 gamma^2
    p384_fsub(u, beta, q);
    p384_fmul(u, u, alpha);
    p384_fsqr(gamma, gamma);
    p384_fadd(gamma, gamma, gamma);
    p384_fadd(gamma, gamma, gamma);
    p384_fadd(gamma, gamma, gamma);
    p384_fsub(q + 1, u, gamma);
    return 0;
}

// q = p1 + (x2, y2, z2) (add-1998-cmo-2), branching on the special cases;
// mixed = 1 when z2 is Montgomery one (8M + 3S, else 12M + 4S). q may alias
// p1; x2, y2, z2 are not q's slots.
@pre(q < P384_NSLOT2 && p1 < P384_NSLOT2 && x2 < P384_NSLOT && y2 < P384_NSLOT && z2 < P384_NSLOT) fn p384_pt_add(q: u64, p1: u64, x2: u64, y2: u64, z2: u64, mixed: u64) -> u64 {
    if p384_iszero(p1 + 2) == 1 {
        p384_copy(q, x2);
        p384_copy(q + 1, y2);
        p384_copy(q + 2, z2);
        return 0;
    }
    if p384_iszero(z2) == 1 {
        if q != p1 {
            p384_copy(q, p1);
            p384_copy(q + 1, p1 + 1);
            p384_copy(q + 2, p1 + 2);
        }
        return 0;
    }
    let z1z1 = P384_PT + 8;
    let z2z2 = P384_PT + 9;
    let u1 = P384_PT + 10;
    let u2 = P384_PT + 11;
    let s1 = P384_PT + 12;
    let s2 = P384_PT + 13;
    let h = P384_PT + 14;
    let r = P384_PT + 15;
    let h2 = P384_PT + 16;
    let h3 = P384_PT + 17;
    let v = P384_PT + 18;
    let x3 = P384_PT + 19;
    let w = P384_PT + 20;
    p384_fsqr(z1z1, p1 + 2);
    if mixed == 1 {
        p384_copy(u1, p1);
        p384_copy(s1, p1 + 1);
    } else {
        p384_fsqr(z2z2, z2);
        p384_fmul(u1, p1, z2z2);
        p384_fmul(s1, p1 + 1, z2);
        p384_fmul(s1, s1, z2z2);
    }
    p384_fmul(u2, x2, z1z1);
    p384_fmul(s2, y2, p1 + 2);
    p384_fmul(s2, s2, z1z1);
    p384_fsub(h, u2, u1);
    p384_fsub(r, s2, s1);
    if p384_iszero(h) == 1 {
        if p384_iszero(r) == 1 {
            p384_pt_dbl(q, p1);
            return 0;
        }
        p384_pt_inf(q);
        return 0;
    }
    p384_fsqr(h2, h);
    p384_fmul(h3, h, h2);
    p384_fmul(v, u1, h2);
    p384_fsqr(x3, r);
    p384_fsub(x3, x3, h3);
    p384_fsub(x3, x3, v);
    p384_fsub(x3, x3, v);
    if mixed == 1 {
        p384_fmul(q + 2, p1 + 2, h);
    } else {
        p384_fmul(w, p1 + 2, z2);
        p384_fmul(q + 2, w, h);
    }
    p384_fsub(w, v, x3);
    p384_fmul(w, w, r);
    p384_fmul(s1, s1, h3);
    p384_fsub(q + 1, w, s1);
    p384_copy(q, x3);
    return 0;
}

// The split table of the affine point (x, y) (Montgomery slots) at dst:
// for i = 0..7 the odd multiples (2 j + 1) 2^(49 i) (x, y), j < n, affine at
// dst + 2 n i + 2 j. Built Jacobian through P384_ACC (2^(49 i) (x, y) by
// 49 doublings each), then all their Z inverted together (one inversion).
@pre(x < P384_NSLOT && y < P384_NSLOT && n >= 1 && n <= 32) fn p384_btab(x: u64, y: u64, n: u64, dst: u64) -> u64 {
    let bb = P384_BB;
    p384_copy(bb, x);
    p384_copy(bb + 1, y);
    p384_copy(bb + 2, P384_ONEM);
    let i = 0;
    while i < 8 fuel 8 {
        p384_pt_dbl(bb + 3, bb);
        let o = P384_BJ + 3 * n * i;
        p384_copy3(P384_ACC, bb);
        p384_inf = 0;
        p384_copy3(o, P384_ACC);
        let j = 1;
        while j < n fuel 32 {
            p384_acc_add(bb + 3, 1, 0);
            p384_copy3(o + 3 * j, P384_ACC);
            j = j + 1;
        }
        if i < 7 {
            p384_copy3(P384_ACC, bb);
            p384_acc_dbl(49);
            p384_copy3(bb, P384_ACC);
        }
        i = i + 1;
    }
    let m = 8 * n;
    p384_copy(P384_BC, P384_BJ + 2);
    let k = 1;
    while k < m fuel 256 {
        p384_fmul(P384_BC + k, P384_BC + k - 1, P384_BJ + 3 * k + 2);
        k = k + 1;
    }
    // T1 = 1 / (Z_0 ... Z_(k-1)) as k goes down; T2 = 1 / Z_k
    p384_finv(P384_T1, P384_BC + m - 1);
    k = m;
    while k > 0 fuel 256 {
        k = k - 1;
        if k > 0 {
            p384_fmul(P384_T2, P384_T1, P384_BC + k - 1);
            p384_fmul(P384_T1, P384_T1, P384_BJ + 3 * k + 2);
        } else {
            p384_copy(P384_T2, P384_T1);
        }
        let dk = dst + 2 * k;
        if dk >= P384_NSLOT1 {
            rt_fatal(91);
        }
        p384_fsqr(P384_T3, P384_T2);
        p384_fmul(dk, P384_BJ + 3 * k, P384_T3);
        p384_fmul(P384_T3, P384_T3, P384_T2);
        p384_fmul(dk + 1, P384_BJ + 3 * k + 1, P384_T3);
    }
    return 0;
}

@pre(d < P384_NSLOT2 && a < P384_NSLOT2) fn p384_copy3(d: u64, a: u64) -> u64 {
    p384_copy(d, a);
    p384_copy(d + 1, a + 1);
    return p384_copy(d + 2, a + 2);
}

// d = 1 / a mod p, both Montgomery (a != 0; d may alias a): the generated
// binary inversion (on aR: then two products by R^2), else a^(p - 2).
@pre(d < P384_NSLOT && a < P384_NSLOT) fn p384_finv(d: u64, a: u64) -> u64 {
    if p384j_binvp != 0 {
        rt_call2(p384j_binvp, d, a);
        p384_fmul(d, d, P384_R2P);
        p384_fmul(d, d, P384_R2P);
        return 0;
    }
    return p384_pow(d, a, P384_PM2, 0);
}

fn p384_init() -> u64 {
    if p384_ready == 1 {
        return 0;
    }
    p384_consts();
    p384_jit_init();
    p384_btab(P384_GX, P384_GY, 32, P384_GT);
    p384_ready = 1;
    return 0;
}

// ---- P384_ACC, the accumulator of u1 G + u2 Q (p384_inf: at infinity) ----

// P384_ACC = 2^k P384_ACC.
fn p384_acc_dbl(k: u64) -> u64 {
    if k == 0 || p384_inf == 1 {
        return 0;
    }
    if p384j_dbl != 0 {
        rt_call2(p384j_dbl, k, 0);
        return 0;
    }
    let i = 0;
    while i < k && i < 400 fuel 400 {
        p384_pt_dbl(P384_ACC, P384_ACC);
        i = i + 1;
    }
    return 0;
}

// P384_ACC += the point at slots s, s + 1 (affine, jac = 0) or s..s + 2
// (Jacobian, jac = 1; not at infinity), negated when neg = 1: the generated
// addition, or p384_pt_add when it hit equal x (or without the kernels).
@pre(s < P384_NSLOT1 && jac <= 1) fn p384_acc_add(s: u64, jac: u64, neg: u64) -> u64 {
    let y = s + 1;
    // Z: s + 2 when Jacobian (every Jacobian caller's point is below P384_NSLOT2)
    let z = P384_ONEM;
    if jac == 1 && s < P384_NSLOT2 {
        z = s + 2;
    }
    if p384_inf == 1 {
        p384_copy(P384_ACC, s);
        if neg == 1 {
            p384_fsub(P384_ACC + 1, P384_ZERO, y);
        } else {
            p384_copy(P384_ACC + 1, y);
        }
        p384_copy(P384_ACC + 2, z);
        p384_inf = 0;
        return 0;
    }
    if p384j_madd != 0 {
        let f = p384j_madd;
        if jac == 1 {
            f = p384j_jadd;
            if neg == 1 {
                f = p384j_jaddn;
            }
        } else if neg == 1 {
            f = p384j_maddn;
        }
        if rt_call2(f, s, 0) == 0 {
            return 0;
        }
        p384_nfb = wadd(p384_nfb, 1);
    }
    if neg == 1 {
        p384_fsub(P384_NEG, P384_ZERO, y);
        y = P384_NEG;
    }
    p384_pt_add(P384_ACC, P384_ACC, s, y, z, 1 - jac);
    p384_inf = p384_iszero(P384_ACC + 2);
    return 0;
}

// Width-w NAF of the plain scalar at slot s (< 2^384) into p384_naf[off..]:
// digit i is 0 or odd with |d| < 2^(w-1), stored (|d| << 1) | negative.
// Returns the digit count (<= 385; zeros may follow it, up to off + 391).
// A nonzero digit leaves k a multiple of 2^w, so k then shifts by w.
@pre(s < P384_NSLOT && w >= 2 && w <= 8 && off <= 400) fn p384_wnaf(s: u64, w: u64, off: Off) -> u64 {
    let o = s * 6;
    let k0 = p384v[o];
    let k1 = p384v[o + 1];
    let k2 = p384v[o + 2];
    let k3 = p384v[o + 3];
    let k4 = p384v[o + 4];
    let k5 = p384v[o + 5];
    let k6 = 0;
    let full = 1 << w;
    let half = full >> 1;
    let i = 0;
    let top = 0;
    while i < 400 fuel 400 {
        if (k0 | k1 | k2 | k3 | k4 | k5 | k6) == 0 {
            return top;
        }
        if (k0 & 1) == 0 {
            p384_naf[off + i] = 0;
        } else {
            let v = k0 & (full - 1);
            let dg = v << 1;
            if v >= half {
                // digit v - 2^w: k += 2^w - v
                let a = wsub(full, v);
                k0 = adc(k0, a, 0);
                k1 = adc(k1, 0, carry());
                k2 = adc(k2, 0, carry());
                k3 = adc(k3, 0, carry());
                k4 = adc(k4, 0, carry());
                k5 = adc(k5, 0, carry());
                k6 = adc(k6, 0, carry());
                dg = (a << 1) | 1;
            } else {
                k0 = wsub(k0, v);
            }
            // k is now a multiple of 2^w: the next w - 1 digits come out 0
            p384_naf[off + i] = dg;
            top = i + 1;
        }
        k0 = (k0 >> 1) | (k1 << 63);
        k1 = (k1 >> 1) | (k2 << 63);
        k2 = (k2 >> 1) | (k3 << 63);
        k3 = (k3 >> 1) | (k4 << 63);
        k4 = (k4 >> 1) | (k5 << 63);
        k5 = (k5 >> 1) | (k6 << 63);
        k6 = k6 >> 1;
        i = i + 1;
    }
    return top;
}

// P384_ACC = u1 G + u2 Q (u1, u2 plain slots), with Q (Montgomery, Z = 1) at
// P384_QTAB: interleaved wNAF, width 7 for G over P384_GT's first part
// (affine), width 5 for Q over 1Q..15Q (Jacobian, built here); runs of
// doublings in one call.
@pre(u1 < P384_NSLOT && u2 < P384_NSLOT) fn p384_mul2(u1: u64, u2: u64) -> u64 {
    let q = P384_QTAB;
    p384_pt_dbl(P384_Q2, q);
    let j = 1;
    while j < 8 fuel 7 {
        p384_pt_add(q + 3 * j, q + 3 * j - 3, P384_Q2, P384_Q2 + 1, P384_Q2 + 2, 0);
        j = j + 1;
    }
    let l1 = p384_wnaf(u1, 7, 0);
    let l2 = p384_wnaf(u2, 5, 400);
    if l1 > 400 {
        l1 = 400;
    }
    if l2 > 400 {
        l2 = 400;
    }
    let k = l1;
    if l2 > k {
        k = l2;
    }
    p384_pt_inf(P384_ACC);
    p384_inf = 1;
    let pend = 0;
    while k > 0 fuel 400 {
        k = k - 1;
        if pend < 400 {
            pend = pend + 1;
        }
        if k < l1 {
            let d1 = p384_naf[k];
            if d1 != 0 {
                p384_acc_dbl(pend);
                pend = 0;
                p384_acc_add(P384_GT + 2 * ((d1 >> 2) & 31), 0, d1 & 1);
            }
        }
        if k < l2 {
            let d2 = p384_naf[400 + k];
            if d2 != 0 {
                p384_acc_dbl(pend);
                pend = 0;
                p384_acc_add(q + 3 * ((d2 >> 2) & 7), 1, d2 & 1);
            }
        }
    }
    p384_acc_dbl(pend);
    return 0;
}

// The same with Q's split table at kt (p384_btab, n = 16): u1 and u2 in
// wNAF (widths 7 and 6), the digit at bit 49 i + j taken from part i of
// the tables at doubling j: 48 doublings in all.
@pre(u1 < P384_NSLOT && u2 < P384_NSLOT && kt <= 9880) fn p384_mul2t(u1: u64, u2: u64, kt: u64) -> u64 {
    let l1 = p384_wnaf(u1, 7, 0);
    let l2 = p384_wnaf(u2, 6, 400);
    p384_pt_inf(P384_ACC);
    p384_inf = 1;
    let pend = 0;
    let j = 49;
    while j > 0 fuel 49 {
        j = j - 1;
        if pend < 400 {
            pend = pend + 1;
        }
        let i = 0;
        while i < 8 fuel 8 {
            let pos = 49 * i + j;
            if pos < l1 {
                let d1 = p384_naf[pos];
                if d1 != 0 {
                    p384_acc_dbl(pend);
                    pend = 0;
                    p384_acc_add(P384_GT + 64 * i + 2 * ((d1 >> 2) & 31), 0, d1 & 1);
                }
            }
            if pos < l2 {
                let d2 = p384_naf[400 + pos];
                if d2 != 0 {
                    p384_acc_dbl(pend);
                    pend = 0;
                    p384_acc_add(kt + 32 * i + 2 * ((d2 >> 2) & 15), 0, d2 & 1);
                }
            }
            i = i + 1;
        }
    }
    p384_acc_dbl(pend);
    return 0;
}

// The split table of the key at P384_X, P384_Y (plain; P384_XM, P384_YM
// Montgomery): its first slot, or 0 for none. A key gets a table (of
// P384_NK, the oldest replaced) the second time it is verified without one
// (p384_seen: a hash of each key verified once, direct mapped).
fn p384_ktab() -> u64 {
    if p384_notab == 1 {
        return 0;
    }
    let xo = P384_X * 6;
    let yo = P384_Y * 6;
    let e = 0;
    while e < P384_NK fuel 32 {
        let o = 12 * e;
        if p384_kok[e] == 1 && p384_kk[o] == p384v[xo] {
            let df = 0;
            let i = 0;
            while i < 6 fuel 6 {
                df = df | (p384_kk[o + i] ^ p384v[xo + i]) | (p384_kk[o + 6 + i] ^ p384v[yo + i]);
                i = i + 1;
            }
            if df == 0 {
                return P384_KT + 256 * e;
            }
        }
        e = e + 1;
    }
    let hs = 0;
    let i = 0;
    while i < 12 fuel 12 {
        let v = p384v[xo + i];
        if i >= 6 {
            v = p384v[yo + i - 6];
        }
        hs = wmul(hs ^ v, 0x9e3779b97f4a7c15);
        hs = hs ^ (hs >> 29);
        i = i + 1;
    }
    hs = hs | 1;
    let si = hs >> 58;
    if p384_seen[si] != hs {
        p384_seen[si] = hs;
        return 0;
    }
    p384_seen[si] = 0;
    e = p384_knext;
    p384_knext = (e + 1) % P384_NK;
    p384_kok[e] = 0;
    let kt = P384_KT + 256 * e;
    p384_btab(P384_XM, P384_YM, 16, kt);
    let o = 12 * e;
    i = 0;
    while i < 6 fuel 6 {
        p384_kk[o + i] = p384v[xo + i];
        p384_kk[o + 6 + i] = p384v[yo + i];
        i = i + 1;
    }
    p384_kok[e] = 1;
    p384_nbuild = wadd(p384_nbuild, 1);
    return kt;
}

// Big-endian 48 bytes at arena address a -> slot d.
@span(a, 48) @pre(d < P384_NSLOT) fn p384_load(d: u64, a: u64) -> u64 {
    let k = 0;
    while k < 6 fuel 6 {
        let o = 40 - 8 * k;
        let v = 0;
        let j = 0;
        while j < 8 fuel 8 {
            v = (v << 8) | load8(a + (o + j));
            j = j + 1;
        }
        p384v[d * 6 + k] = v;
        k = k + 1;
    }
    return 0;
}

// ECDSA verification on slots P384_E (digest), P384_R, P384_S, P384_X,
// P384_Y. 0 valid, 2 invalid.
fn p384_verify_slots() -> u64 {
    p384_nver = wadd(p384_nver, 1);
    if p384_iszero(P384_S) == 1 || p384_lt(P384_S, P384_N) == 0 {
        return 2;
    }
    if p384_iszero(P384_R) == 1 || p384_lt(P384_R, P384_N) == 0 {
        return 2;
    }
    if p384_lt(P384_X, P384_P) == 0 || p384_lt(P384_Y, P384_P) == 0 {
        return 2;
    }
    // On the curve: y^2 == x^3 - 3x + b (Montgomery).
    p384_fmul(P384_XM, P384_X, P384_R2P);
    p384_fmul(P384_YM, P384_Y, P384_R2P);
    p384_fsqr(P384_T1, P384_YM);
    p384_fsqr(P384_T2, P384_XM);
    p384_fmul(P384_T2, P384_T2, P384_XM);
    p384_fsub(P384_T2, P384_T2, P384_XM);
    p384_fsub(P384_T2, P384_T2, P384_XM);
    p384_fsub(P384_T2, P384_T2, P384_XM);
    p384_fadd(P384_T2, P384_T2, P384_BM);
    if p384_eq(P384_T1, P384_T2) == 0 {
        return 2;
    }
    // e = digest mod n (n > 2^383, so one subtraction).
    if p384_lt(P384_E, P384_N) == 0 {
        p384_subi(P384_E, P384_E, P384_N);
    }
    // w = s^-1 (Montgomery mod n); u1 = e w, u2 = r w come out plain.
    if p384j_binvn != 0 {
        rt_call2(p384j_binvn, P384_W, P384_S);
        p384_nmul(P384_W, P384_W, P384_R2N);
    } else {
        p384_nmul(P384_W, P384_S, P384_R2N);
        p384_pow(P384_W, P384_W, P384_NM2, 1);
    }
    p384_nmul(P384_U1, P384_E, P384_W);
    p384_nmul(P384_U2, P384_R, P384_W);
    let kt = p384_ktab();
    if kt != 0 {
        p384_ntab = wadd(p384_ntab, 1);
        p384_mul2t(P384_U1, P384_U2, kt);
    } else {
        let q = P384_QTAB;
        p384_copy(q, P384_XM);
        p384_copy(q + 1, P384_YM);
        p384_copy(q + 2, P384_ONEM);
        p384_mul2(P384_U1, P384_U2);
    }
    if p384_iszero(P384_ACC + 2) == 1 {
        return 2;
    }
    // x(R) mod n == r without inverting Z: X == r Z^2, or (r + n) Z^2 when
    // r + n < p.
    p384_fsqr(P384_T1, P384_ACC + 2);
    p384_fmul(P384_T3, P384_R, P384_R2P);
    p384_fmul(P384_T2, P384_T3, P384_T1);
    if p384_eq(P384_T2, P384_ACC) == 1 {
        return 0;
    }
    if p384_lt(P384_R, P384_PMN) == 1 {
        p384_fadd(P384_T3, P384_R, P384_N);
        p384_fmul(P384_T3, P384_T3, P384_R2P);
        p384_fmul(P384_T2, P384_T3, P384_T1);
        if p384_eq(P384_T2, P384_ACC) == 1 {
            return 0;
        }
    }
    return 2;
}

// p384_verify without the cache.
@span(hash48, 48, r48, 48, s48, 48, x48, 48, y48, 48) fn p384_verify_nc(hash48: u64, r48: u64, s48: u64, x48: u64, y48: u64) -> u64 {
    p384_init();
    p384_load(P384_E, hash48);
    p384_load(P384_R, r48);
    p384_load(P384_S, s48);
    p384_load(P384_X, x48);
    p384_load(P384_Y, y48);
    return p384_verify_slots();
}

@span(hash48, 48, r48, 48, s48, 48, x48, 48, y48, 48) fn p384_verify(hash48: u64, r48: u64, s48: u64, x48: u64, y48: u64) -> u64 {
    let i = 0;
    while i < 6 fuel 6 {
        p384_cw[i] = load64(hash48 + 8 * i);
        p384_cw[6 + i] = load64(r48 + 8 * i);
        p384_cw[12 + i] = load64(s48 + 8 * i);
        p384_cw[18 + i] = load64(x48 + 8 * i);
        p384_cw[24 + i] = load64(y48 + 8 * i);
        i = i + 1;
    }
    let hs = 0;
    i = 0;
    while i < 30 fuel 30 {
        hs = wmul(hs ^ p384_cw[i], 0x9e3779b97f4a7c15);
        hs = hs ^ (hs >> 29);
        i = i + 1;
    }
    let e = hs >> 56;
    let o = e * 30;
    if p384_cv[e] == 1 {
        let df = 0;
        i = 0;
        while i < 30 fuel 30 {
            df = df | (p384_ck[o + i] ^ p384_cw[i]);
            i = i + 1;
        }
        if df == 0 {
            p384_nhit = wadd(p384_nhit, 1);
            return 0;
        }
    }
    let res = p384_verify_nc(hash48, r48, s48, x48, y48);
    if res == 0 {
        i = 0;
        while i < 30 fuel 30 {
            p384_ck[o + i] = p384_cw[i];
            i = i + 1;
        }
        p384_cv[e] = 1;
    }
    return res;
}

// ---- SHA-384 (SHA-512 compression, 64-bit words) ----

// One compression of s384blk into s384h.
@total fn s384_block() -> u64 {
    let t = 0;
    while t < 16 fuel 16 {
        let o = 8 * t;
        s384w[t] = (s384blk[o] << 56) | (s384blk[o + 1] << 48) | (s384blk[o + 2] << 40) | (s384blk[o + 3] << 32) | (s384blk[o + 4] << 24) | (s384blk[o + 5] << 16) | (s384blk[o + 6] << 8) | s384blk[o + 7];
        t = t + 1;
    }
    while t < 80 fuel 64 {
        let x = s384w[t - 15];
        let y = s384w[t - 2];
        let s0 = rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7);
        let s1 = rotr(y, 19) ^ rotr(y, 61) ^ (y >> 6);
        s384w[t] = wadd(wadd(s384w[t - 16], s0), wadd(s384w[t - 7], s1));
        t = t + 1;
    }
    let a = s384h[0];
    let b = s384h[1];
    let c = s384h[2];
    let d = s384h[3];
    let e = s384h[4];
    let f = s384h[5];
    let g = s384h[6];
    let h = s384h[7];
    let i = 0;
    while i < 80 fuel 80 {
        let bs1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        let ch = (e & f) ^ ((e ^ 18446744073709551615) & g);
        let t1 = wadd(wadd(wadd(h, bs1), wadd(ch, s384k[i])), s384w[i]);
        let bs0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = wadd(bs0, maj);
        h = g;
        g = f;
        f = e;
        e = wadd(d, t1);
        d = c;
        c = b;
        b = a;
        a = wadd(t1, t2);
        i = i + 1;
    }
    s384h[0] = wadd(s384h[0], a);
    s384h[1] = wadd(s384h[1], b);
    s384h[2] = wadd(s384h[2], c);
    s384h[3] = wadd(s384h[3], d);
    s384h[4] = wadd(s384h[4], e);
    s384h[5] = wadd(s384h[5], f);
    s384h[6] = wadd(s384h[6], g);
    s384h[7] = wadd(s384h[7], h);
    return 0;
}

@span(src, n, out48, 48) @pre(n <= 16777216) fn sha384(src: u64, n: u64, out48: u64) -> u64 {
    if s384_ready == 0 {
        s384_consts();
    }
    s384_iv();
    let i = 0;
    while i < n fuel 16777216 {
        let f = i & 127;
        s384blk[f] = load8(src + i);
        if f == 127 {
            s384_block();
        }
        i = i + 1;
    }
    let fill = n & 127;
    s384blk[fill] = 0x80;
    fill = fill + 1;
    if fill > 112 {
        while fill < 128 fuel 128 {
            s384blk[fill] = 0;
            fill = fill + 1;
        }
        s384_block();
        fill = 0;
    }
    while fill < 120 fuel 128 {
        s384blk[fill] = 0;
        fill = fill + 1;
    }
    // 128-bit length; the high 64 bits hold n >> 61.
    let hi = n >> 61;
    let bits = n << 3;
    let k = 0;
    while k < 8 fuel 8 {
        s384blk[112 + k] = (hi >> (56 - 8 * k)) & 255;
        s384blk[120 + k] = (bits >> (56 - 8 * k)) & 255;
        k = k + 1;
    }
    s384_block();
    let j = 0;
    while j < 6 fuel 6 {
        let x = s384h[j];
        k = 0;
        while k < 8 fuel 8 {
            store8(out48 + 8 * j + k, (x >> (56 - 8 * k)) & 255);
            k = k + 1;
        }
        j = j + 1;
    }
    return 0;
}

@total fn s384_consts() -> u64 {
    s384k[0] = 0x428a2f98d728ae22;
    s384k[1] = 0x7137449123ef65cd;
    s384k[2] = 0xb5c0fbcfec4d3b2f;
    s384k[3] = 0xe9b5dba58189dbbc;
    s384k[4] = 0x3956c25bf348b538;
    s384k[5] = 0x59f111f1b605d019;
    s384k[6] = 0x923f82a4af194f9b;
    s384k[7] = 0xab1c5ed5da6d8118;
    s384k[8] = 0xd807aa98a3030242;
    s384k[9] = 0x12835b0145706fbe;
    s384k[10] = 0x243185be4ee4b28c;
    s384k[11] = 0x550c7dc3d5ffb4e2;
    s384k[12] = 0x72be5d74f27b896f;
    s384k[13] = 0x80deb1fe3b1696b1;
    s384k[14] = 0x9bdc06a725c71235;
    s384k[15] = 0xc19bf174cf692694;
    s384k[16] = 0xe49b69c19ef14ad2;
    s384k[17] = 0xefbe4786384f25e3;
    s384k[18] = 0x0fc19dc68b8cd5b5;
    s384k[19] = 0x240ca1cc77ac9c65;
    s384k[20] = 0x2de92c6f592b0275;
    s384k[21] = 0x4a7484aa6ea6e483;
    s384k[22] = 0x5cb0a9dcbd41fbd4;
    s384k[23] = 0x76f988da831153b5;
    s384k[24] = 0x983e5152ee66dfab;
    s384k[25] = 0xa831c66d2db43210;
    s384k[26] = 0xb00327c898fb213f;
    s384k[27] = 0xbf597fc7beef0ee4;
    s384k[28] = 0xc6e00bf33da88fc2;
    s384k[29] = 0xd5a79147930aa725;
    s384k[30] = 0x06ca6351e003826f;
    s384k[31] = 0x142929670a0e6e70;
    s384k[32] = 0x27b70a8546d22ffc;
    s384k[33] = 0x2e1b21385c26c926;
    s384k[34] = 0x4d2c6dfc5ac42aed;
    s384k[35] = 0x53380d139d95b3df;
    s384k[36] = 0x650a73548baf63de;
    s384k[37] = 0x766a0abb3c77b2a8;
    s384k[38] = 0x81c2c92e47edaee6;
    s384k[39] = 0x92722c851482353b;
    s384k[40] = 0xa2bfe8a14cf10364;
    s384k[41] = 0xa81a664bbc423001;
    s384k[42] = 0xc24b8b70d0f89791;
    s384k[43] = 0xc76c51a30654be30;
    s384k[44] = 0xd192e819d6ef5218;
    s384k[45] = 0xd69906245565a910;
    s384k[46] = 0xf40e35855771202a;
    s384k[47] = 0x106aa07032bbd1b8;
    s384k[48] = 0x19a4c116b8d2d0c8;
    s384k[49] = 0x1e376c085141ab53;
    s384k[50] = 0x2748774cdf8eeb99;
    s384k[51] = 0x34b0bcb5e19b48a8;
    s384k[52] = 0x391c0cb3c5c95a63;
    s384k[53] = 0x4ed8aa4ae3418acb;
    s384k[54] = 0x5b9cca4f7763e373;
    s384k[55] = 0x682e6ff3d6b2b8a3;
    s384k[56] = 0x748f82ee5defb2fc;
    s384k[57] = 0x78a5636f43172f60;
    s384k[58] = 0x84c87814a1f0ab72;
    s384k[59] = 0x8cc702081a6439ec;
    s384k[60] = 0x90befffa23631e28;
    s384k[61] = 0xa4506cebde82bde9;
    s384k[62] = 0xbef9a3f7b2c67915;
    s384k[63] = 0xc67178f2e372532b;
    s384k[64] = 0xca273eceea26619c;
    s384k[65] = 0xd186b8c721c0c207;
    s384k[66] = 0xeada7dd6cde0eb1e;
    s384k[67] = 0xf57d4f7fee6ed178;
    s384k[68] = 0x06f067aa72176fba;
    s384k[69] = 0x0a637dc5a2c898a6;
    s384k[70] = 0x113f9804bef90dae;
    s384k[71] = 0x1b710b35131c471b;
    s384k[72] = 0x28db77f523047d84;
    s384k[73] = 0x32caab7b40c72493;
    s384k[74] = 0x3c9ebe0a15c9bebc;
    s384k[75] = 0x431d67c49c100d4c;
    s384k[76] = 0x4cc5d4becb3e42b6;
    s384k[77] = 0x597f299cfc657e2a;
    s384k[78] = 0x5fcb6fab3ad6faec;
    s384k[79] = 0x6c44198c4a475817;
    s384_ready = 1;
    return 0;
}

@total fn s384_iv() -> u64 {
    s384h[0] = 0xcbbb9d5dc1059ed8;
    s384h[1] = 0x629a292a367cd507;
    s384h[2] = 0x9159015a3070dd17;
    s384h[3] = 0x152fecd8f70e5939;
    s384h[4] = 0x67332667ffc00b31;
    s384h[5] = 0x8eb44a8768581511;
    s384h[6] = 0xdb0c2e0d64f98fa7;
    s384h[7] = 0x47b5481dbefa4fa4;
    return 0;
}

unitless p384_verify_nc.hash48 "the address of the 48-byte message digest a P-384 signature signs, none of rt.tl's 32-byte hash units";
unitless p384_verify.hash48 "the address of the 48-byte message digest a P-384 signature signs, none of rt.tl's 32-byte hash units";
