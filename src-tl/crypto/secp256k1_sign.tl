// Constant-time secp256k1 ECDSA signing in tl0 (Ethereum style recoverable
// signatures), on top of secp256k1.tl's field, scalar and doubling layers.
//
// Build: crypto/sha256.tl crypto/secp256k1.tl crypto/secp256k1_sign.tl
// (plus rt.tl for arena_alloc in drivers).
// API: sign_hash(hash32, key32, out65) with arena addresses of big-endian
// bytes; writes r || s || recid (recid 0..3: bit 0 the y parity of k*G,
// bit 1 set when its x overflowed n) and returns 0, or returns 2 for a key
// outside [1, n-1] (3 for r = 0 or s = 0, probability ~2^-256, where
// libsecp256k1 would draw another nonce).
//
// Matches libsecp256k1's secp256k1_ecdsa_sign_recoverable with its default
// nonce function: k from RFC 6979 with HMAC-SHA256 over key32 ||
// (hash mod n), the RFC's retry step when the first k is not in [1, n-1]
// (both candidates are always computed and one is selected by mask; a
// third would be needed with probability ~2^-256), s normalized to
// s <= n/2 with the recid's parity bit flipped.
//
// Constant time: everything after sign_hash's public key-range check is
// ct_ and passes ctlint. HMAC-SHA256 runs on fixed public lengths with the
// padding written at public positions straight into ct_sha256_block's
// block. k*G uses fixed 4-bit windows over a public affine table of
// 0*G..15*G (built once by sg_init), a full masked scan per window and a
// complete mixed addition: the generic formula, with the doubling, P1 = inf
// and P2 = inf cases chosen by masks; k^-1 is ct_sc_inv.

// Scalar and point slots of skf (secp256k1.tl leaves 430..511 unused).
@slots(skf, 1) const SG_K = 430;
@slots(skf, 1) const SG_KEY = 431;
@slots(skf, 1) const SG_Z = 432;
@slots(skf, 1) const SG_RR = 433;
@slots(skf, 1) const SG_SS = 434;
@slots(skf, 1) const SG_TMP = 435;
@slots(skf, 1) const SG_KI = 436;
@slots(skf, 1) const SG_K2 = 437;
@slots(skf, 1) const SG_X = 438;
@slots(skf, 1) const SG_Y = 439;
@slots(skf, 32) const SG_TAB = 440;
@slots(skf, 3) const SG_ACC = 472;
@slots(skf, 3) const SG_T = 475;
@slots(skf, 3) const SG_D = 478;
@slots(skf, 2) const SG_SEL = 481;
@slots(skf, 20) const SG_A = 483;
@slots(skf, 1) const SG_ZI = 503;
@slots(skf, 1) const SG_ZI2 = 504;

var sg_ready: u64;
var sg_k: [u8; 32];
var sgn_v: [u8; 32];
var sg_key: [u8; 32];
var sg_h: [u8; 32];
var sg_msg: [u8; 128];
var sg_hb: [u8; 256];
var sg_dig: [u8; 32];

// The affine table j*G, j = 1..15, at SG_TAB + 2j (entry 0 holds G as a
// dummy that the P2 = inf mask discards). Public; built once.
// ct-public-fn: builds the table of j G, public multiples of the generator, in the field slots signing shares
fn sg_init() -> u64 {
    if sg_ready == 1 {
        return 0;
    }
    sk_init();
    sha256_init();
    ct_sk_copy(SG_TAB, SK_GX);
    ct_sk_copy(SG_TAB + 1, SK_GY);
    // j G on secp256k1.tl's 64-bit engine: K6_ACC = G, then += G.
    ct_k6_copy(K6_ACC, K6_GTAB);
    ct_k6_copy(K6_ACC + 1, K6_GTAB + 2);
    ct_k6_copy(K6_ACC + 2, K6_ONE);
    k6_inf = 0;
    let zi = K6_V + 8;
    let zi2 = K6_V + 9;
    let t = K6_V + 10;
    let j = 1;
    while j < 16 fuel 15 {
        ct_k6_inv(zi, K6_ACC + 2);
        ct_k6_sqr(zi2, zi);
        ct_k6_mul(t, K6_ACC, zi2);
        ct_k6_to32(SG_TAB + 2 * j, t);
        ct_k6_mul(zi2, zi2, zi);
        ct_k6_mul(t, K6_ACC + 1, zi2);
        ct_k6_to32(SG_TAB + 2 * j + 1, t);
        k6_madd(K6_GTAB, K6_GTAB + 2);
        j = j + 1;
    }
    sg_ready = 1;
    return 0;
}

// ---- HMAC-SHA256 (RFC 2104) on public lengths ----

// SHA-256 of sg_hb[0..n] (n <= 183, public): pads in place, then
// compresses; the state is left in s2h.
// ct-public: n
@pre(n <= 183)
fn ct_sg_sha(n: u64) -> u64 {
    let nb = (n + 72) / 64;
    let tot = nb * 64;
    sg_hb[n] = 0x80;
    let j = n + 1;
    let lim = tot - 8;
    while j < lim fuel 256 {
        sg_hb[j] = 0;
        j = j + 1;
    }
    let bits = n * 8;
    let k = 0;
    while k < 8 fuel 8 {
        sg_hb[tot - 8 + k] = (bits >> (56 - 8 * k)) & 255;
        k = k + 1;
    }
    s2h[0] = 0x6a09e667;
    s2h[1] = 0xbb67ae85;
    s2h[2] = 0x3c6ef372;
    s2h[3] = 0xa54ff53a;
    s2h[4] = 0x510e527f;
    s2h[5] = 0x9b05688c;
    s2h[6] = 0x1f83d9ab;
    s2h[7] = 0x5be0cd19;
    let b = 0;
    while b < nb fuel 4 {
        k = 0;
        while k < 64 fuel 64 {
            s2blk[k] = sg_hb[b * 64 + k];
            k = k + 1;
        }
        ct_sha256_block();
        b = b + 1;
    }
    k = 0;
    while k < 8 fuel 8 {
        sg_dig[4 * k] = s2h[k] >> 24;
        sg_dig[4 * k + 1] = (s2h[k] >> 16) & 255;
        sg_dig[4 * k + 2] = (s2h[k] >> 8) & 255;
        sg_dig[4 * k + 3] = s2h[k] & 255;
        k = k + 1;
    }
    return 0;
}

// sg_dig = HMAC-SHA256(key sg_k, sg_msg[0..n]).
// ct-public: n
@pre(n <= 119)
fn ct_sg_hmac(n: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        sg_hb[i] = sg_k[i] ^ 0x36;
        i = i + 1;
    }
    while i < 64 fuel 32 {
        sg_hb[i] = 0x36;
        i = i + 1;
    }
    i = 0;
    while i < n fuel 128 {
        sg_hb[64 + i] = sg_msg[i];
        i = i + 1;
    }
    ct_sg_sha(64 + n);
    i = 0;
    while i < 32 fuel 32 {
        sg_hb[i] = sg_k[i] ^ 0x5c;
        sg_hb[64 + i] = sg_dig[i];
        i = i + 1;
    }
    while i < 64 fuel 32 {
        sg_hb[i] = 0x5c;
        i = i + 1;
    }
    ct_sg_sha(96);
    return 0;
}

// sg_msg = V || b || key || h when n is 97, V || b when 33, V when 32.
// ct-public: b n
@pre(b <= 1 && n <= 97)
fn ct_sg_msg(b: u64, n: u64) -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        sg_msg[i] = sgn_v[i];
        sg_msg[33 + i] = sg_key[i];
        sg_msg[65 + i] = sg_h[i];
        i = i + 1;
    }
    sg_msg[32] = b;
    ct_sg_hmac(n);
    return 0;
}

@total fn ct_sg_dig_to_k() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        sg_k[i] = sg_dig[i];
        i = i + 1;
    }
    return 0;
}

@total fn ct_sg_dig_to_v() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        sgn_v[i] = sg_dig[i];
        i = i + 1;
    }
    return 0;
}

// Slot d = sgn_v as a big-endian integer.
// ct-public: d
@slots(skf, d)
fn ct_sg_v_slot(d: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = 28 - 4 * k;
        skf[d * 8 + k] = (sgn_v[o] << 24) | (sgn_v[o + 1] << 16) | (sgn_v[o + 2] << 8) | sgn_v[o + 3];
        k = k + 1;
    }
    return 0;
}

// RFC 6979 section 3.2 (libsecp256k1's nonce_function_rfc6979 without
// extra data): k into SG_K, from sg_key and sg_h (hash mod n, bytes).
fn ct_sg_nonce() -> u64 {
    let i = 0;
    while i < 32 fuel 32 {
        sgn_v[i] = 1;
        sg_k[i] = 0;
        i = i + 1;
    }
    ct_sg_msg(0, 97);
    ct_sg_dig_to_k();
    ct_sg_msg(0, 32);
    ct_sg_dig_to_v();
    ct_sg_msg(1, 97);
    ct_sg_dig_to_k();
    ct_sg_msg(0, 32);
    ct_sg_dig_to_v();
    ct_sg_msg(0, 32);
    ct_sg_dig_to_v();
    ct_sg_v_slot(SG_K);
    ct_sg_msg(0, 33);
    ct_sg_dig_to_k();
    ct_sg_msg(0, 32);
    ct_sg_dig_to_v();
    ct_sg_msg(0, 32);
    ct_sg_dig_to_v();
    ct_sg_v_slot(SG_K2);
    let ok = (1 ^ ct_sk_iszero(SG_K)) & ct_sk_lt(SG_K, SK_N);
    ct_sk_cmov(SG_K, SG_K2, 1 ^ ok);
    return 0;
}

// ---- k * G ----

// Point d = flag ? a : d (three slots).
// ct-public: d a
@slots(skf, d, a)
fn ct_sg_pcmov(d: u64, a: u64, flag: u64) -> u64 {
    ct_sk_cmov(d, a, flag);
    ct_sk_cmov(d + 1, a + 1, flag);
    ct_sk_cmov(d + 2, a + 2, flag);
    return 0;
}

// SG_ACC += SG_SEL (affine), or += infinity when inf2 is 1. Complete:
// add-2007-bl mixed formula, with the doubling (H = R = 0), SG_ACC = inf
// and inf2 cases selected by masks (H = 0, R != 0 gives Z3 = 0 itself).
fn ct_sg_madd(inf2: u64) -> u64 {
    let z1z1 = SG_A;
    let u2 = SG_A + 1;
    let s2 = SG_A + 2;
    let h = SG_A + 3;
    let r = SG_A + 4;
    let hh = SG_A + 5;
    let hhh = SG_A + 6;
    let v = SG_A + 7;
    let x3 = SG_A + 8;
    let w = SG_A + 9;
    ct_fe_sqr(z1z1, SG_ACC + 2);
    ct_fe_mul(u2, SG_SEL, z1z1);
    ct_fe_mul(s2, SG_SEL + 1, SG_ACC + 2);
    ct_fe_mul(s2, s2, z1z1);
    ct_fe_sub(h, u2, SG_ACC);
    ct_fe_sub(r, s2, SG_ACC + 1);
    let inf1 = ct_sk_iszero(SG_ACC + 2);
    let dbl = ct_sk_iszero(h) & ct_sk_iszero(r) & (1 ^ inf1);
    ct_fe_sqr(hh, h);
    ct_fe_mul(hhh, h, hh);
    ct_fe_mul(v, SG_ACC, hh);
    ct_fe_sqr(x3, r);
    ct_fe_sub(x3, x3, hhh);
    ct_fe_sub(x3, x3, v);
    ct_fe_sub(x3, x3, v);
    ct_fe_sub(w, v, x3);
    ct_fe_mul(w, w, r);
    ct_fe_mul(hhh, SG_ACC + 1, hhh);
    ct_fe_sub(SG_T + 1, w, hhh);
    ct_sk_copy(SG_T, x3);
    ct_fe_mul(SG_T + 2, SG_ACC + 2, h);
    ct_pt_dbl(SG_D, SG_ACC);
    ct_sg_pcmov(SG_T, SG_D, dbl);
    ct_sk_cmov(SG_T, SG_SEL, inf1);
    ct_sk_cmov(SG_T + 1, SG_SEL + 1, inf1);
    ct_sk_cmov(SG_T + 2, SK_ONE, inf1);
    ct_sg_pcmov(SG_T, SG_ACC, inf2);
    ct_sk_copy(SG_ACC, SG_T);
    ct_sk_copy(SG_ACC + 1, SG_T + 1);
    ct_sk_copy(SG_ACC + 2, SG_T + 2);
    return 0;
}

// SG_ACC = k * G for the scalar in slot k (fixed 4-bit windows, top down).
// ct-public: k
@slots(skf, k)
fn ct_sg_mulg(k: u64) -> u64 {
    ct_sk_copy(SG_ACC, SK_ONE);
    ct_sk_copy(SG_ACC + 1, SK_ONE);
    ct_sk_copy(SG_ACC + 2, SK_ZERO);
    let i = 0;
    while i < 64 fuel 64 {
        let wi = 63 - i;
        let digit = (skf[k * 8 + (wi >> 3)] >> (4 * (wi & 7))) & 15;
        ct_pt_dbl(SG_ACC, SG_ACC);
        ct_pt_dbl(SG_ACC, SG_ACC);
        ct_pt_dbl(SG_ACC, SG_ACC);
        ct_pt_dbl(SG_ACC, SG_ACC);
        ct_sk_copy(SG_SEL, SG_TAB);
        ct_sk_copy(SG_SEL + 1, SG_TAB + 1);
        let j = 1;
        while j < 16 fuel 15 {
            let x = digit ^ j;
            let f = 1 ^ ((x | wsub(0, x)) >> 63);
            ct_sk_cmov(SG_SEL, SG_TAB + 2 * j, f);
            ct_sk_cmov(SG_SEL + 1, SG_TAB + 2 * j + 1, f);
            j = j + 1;
        }
        ct_sg_madd(1 ^ ((digit | wsub(0, digit)) >> 63));
        i = i + 1;
    }
    return 0;
}

// ---- signing ----

// Big-endian 32 bytes at arena address a -> slot d.
// ct-public: d a
@slots(skf, d) @span(a, 32)
fn ct_sg_load_be(d: u64, a: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = a + 28 - 4 * k;
        skf[d * 8 + k] = (load8(o) << 24) | (load8(o + 1) << 16) | (load8(o + 2) << 8) | load8(o + 3);
        k = k + 1;
    }
    return 0;
}

// Slot s -> big-endian 32 bytes at arena address a.
// ct-public: s a
@slots(skf, s) @span(a, 32)
fn ct_sg_store_be(s: u64, a: u64) -> u64 {
    let k = 0;
    while k < 8 fuel 8 {
        let o = a + 28 - 4 * k;
        let x = skf[s * 8 + k];
        store8(o, (x >> 24) & 255);
        store8(o + 1, (x >> 16) & 255);
        store8(o + 2, (x >> 8) & 255);
        store8(o + 3, x & 255);
        k = k + 1;
    }
    return 0;
}

// Signs with the key already in SG_KEY (valid). Returns 1 when r or s is
// zero, else 0; the signature is at out65.
// ct-public: hash32 key32 out65
@span(hash32, 32, key32, 32, out65, 65)
fn ct_sg_sign(hash32: u64, key32: u64, out65: u64) -> u64 {
    ct_sg_load_be(SG_TMP, hash32);
    ct_sc_reduce(SG_Z, SG_TMP);
    let i = 0;
    while i < 32 fuel 32 {
        sg_key[i] = load8(key32 + i);
        i = i + 1;
    }
    ct_sg_store_be(SG_Z, out65);
    i = 0;
    while i < 32 fuel 32 {
        sg_h[i] = load8(out65 + i);
        i = i + 1;
    }
    ct_sg_nonce();
    ct_sg_mulg(SG_K);
    ct_fe_inv(SG_ZI, SG_ACC + 2);
    ct_fe_sqr(SG_ZI2, SG_ZI);
    ct_fe_mul(SG_X, SG_ACC, SG_ZI2);
    ct_fe_mul(SG_ZI2, SG_ZI2, SG_ZI);
    ct_fe_mul(SG_Y, SG_ACC + 1, SG_ZI2);
    ct_sc_reduce(SG_RR, SG_X);
    let recid = (skf[SG_Y * 8] & 1) | ((1 ^ ct_sk_lt(SG_X, SK_N)) << 1);
    ct_sc_mul(SG_TMP, SG_RR, SG_KEY);
    ct_sc_add(SG_TMP, SG_TMP, SG_Z);
    ct_sc_inv(SG_KI, SG_K);
    ct_sc_mul(SG_SS, SG_KI, SG_TMP);
    let high = ct_sk_lt(SK_NH, SG_SS);
    ct_sc_sub(SG_TMP, SK_ZERO, SG_SS);
    ct_sk_cmov(SG_SS, SG_TMP, high);
    recid = recid ^ high;
    ct_sg_store_be(SG_RR, out65);
    ct_sg_store_be(SG_SS, out65 + 32);
    store8(out65 + 64, recid);
    let bad = ct_sk_iszero(SG_RR) | ct_sk_iszero(SG_SS);
    ct_sk_copy(SG_K, SK_ZERO);
    ct_sk_copy(SG_K2, SK_ZERO);
    ct_sk_copy(SG_KI, SK_ZERO);
    ct_sk_copy(SG_KEY, SK_ZERO);
    i = 0;
    while i < 32 fuel 32 {
        sg_k[i] = 0;
        sgn_v[i] = 0;
        sg_key[i] = 0;
        i = i + 1;
    }
    return bad;
}

// Recoverable ECDSA signature of hash32 under key32 into out65 (r || s ||
// recid). 0 ok, 2 key not in [1, n-1], 3 r or s zero. Only the key's
// validity (also in the result) decides a branch.
// ct-public-out: out65
// ct-secret: key32
// ct-entry
// ct-public: hash32 key32 out65
@span(hash32, 32, key32, 32, out65, 65)
fn sign_hash(hash32: u64, key32: u64, out65: u64) -> u64 {
    // ct-trusted: builds the public tables of multiples of G
    sg_init();
    ct_sg_load_be(SG_KEY, key32);
    // ct-declassify: the key's validity is the result
    let valid = (1 ^ ct_sk_iszero(SG_KEY)) & ct_sk_lt(SG_KEY, SK_N);
    if valid == 0 {
        ct_sk_copy(SG_KEY, SK_ZERO);
        return 2;
    }
    let bad = ct_sg_sign(hash32, key32, out65);
    // ct-declassify: r or s zero is the result
    if bad != 0 {
        return 3;
    }
    return 0;
}
