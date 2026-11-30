// SHA-256 (FIPS 180-4) in tl0: for P256/WebAuthn transaction signatures,
// the 0x02 precompile and BLS hash_to_G1 (expand_message_xmd).
//
// Build: crypto/sha256.tl YOURS.tl (needs nothing else).
// API (lengths public, data may be secret):
//   sha256_mem(addr, len)       hash len bytes at an arena address; the
//                               digest lands in s2out[0..32] (bytes)
//   sha256_to(src, n, dst)      same, then stores the 32 digest bytes at
//                               arena address dst; returns 0
//   Streaming over pieces: sha256_init(); sha256_update(addr, len) any
//   number of times; sha256_final() (digest in s2out).
//   ct_sha256_block()           one compression of the bytes in s2blk into
//                               s2h (for callers that pad themselves)
//   sha256_blocks(p, n)         s2h += compress of the n whole 64-byte
//                               blocks at arena address p
// Opt-in SHA extensions: link crypto/x86_jit.tl and crypto/sha256_shani.tl
// as well and call sha256_use_shani() (1 when the CPU has them): from then
// on every compression of sha256_update / sha256_final (sha256_blocks) runs
// on x86_jit.tl's generated SHA-NI code, also constant time. Default off,
// and sha256.tl alone never needs those files (s2_jit_fn stays 0).
// Words are u64 holding 32-bit values; sums are masked to 32 bits.
//
// Fast path: whole 64-byte blocks are read from memory with load64 and a
// byte swap straight into s2w (ct_sha256_load) whenever the partial-block
// buffer s2blk is empty; partial blocks, padding and the digest move as
// 8-byte words. The rounds (ct_sha256_w) are FIPS 180-4 6.2.2 unrolled
// over locals with these exact rewrites:
//   - no register shuffle: round i names the working variables rotated by
//     i, so it writes only the new e (into d's local) and the new a (h's);
//   - a..h are held doubled, x * (2^32 + 1) = x | (x << 32), so rotr32(x, n)
//     is the low 32 bits of xx >> n; Ch, Maj and xor of doubled words are
//     doubled, sums use wrapping wadd (a sum mod 2^32 reads only each
//     term's low 32 bits), then mask and double again: (s & M) * 0x100000001;
//   - Ch(e,f,g) = g ^ (e & (f ^ g)); Maj(a,b,c) = b ^ ((a ^ b) & (b ^ c)),
//     reusing a ^ b as the next round's b ^ c;
//   - the schedule W is 16 rolling plain (undoubled) locals, computed in the
//     round that uses it; its sigma rotations double a temporary;
//   - K is immediates.
// ct_ functions have no branches and only constant or
// loop-counter indices; the rest branches only on public lengths.

const S2_M32 = 4294967295;

var s2k: [u64; 64];
@range(4294967295) var s2h: [u64; 8];
var s2w: [u64; 64];
var s2blk: [u8; 64];
var s2out: [u8; 32];
// ct-public: buffer fill, length, setup flag and the SHA-NI code (public)
var s2_fill: u64;
// ct-public: total
var s2_total: u64;
// ct-public: ready
var s2_ready: u64;
// ct-public: jit
var s2_jit_fn: u64;        // 0: tl0 rounds; else x86_jit.tl's xjn_sha256_build()
// ct-public: jit state
var s2_jit_st: u64;        // its state (xjn_st: H || K || count || shuffle)

// The round constants as a table (the unrolled rounds use immediates; the
// table is for x86_jit's driver and other readers).
@total fn sha256_consts() -> u64 {
    s2k[0] = 0x428a2f98; s2k[1] = 0x71374491; s2k[2] = 0xb5c0fbcf; s2k[3] = 0xe9b5dba5;
    s2k[4] = 0x3956c25b; s2k[5] = 0x59f111f1; s2k[6] = 0x923f82a4; s2k[7] = 0xab1c5ed5;
    s2k[8] = 0xd807aa98; s2k[9] = 0x12835b01; s2k[10] = 0x243185be; s2k[11] = 0x550c7dc3;
    s2k[12] = 0x72be5d74; s2k[13] = 0x80deb1fe; s2k[14] = 0x9bdc06a7; s2k[15] = 0xc19bf174;
    s2k[16] = 0xe49b69c1; s2k[17] = 0xefbe4786; s2k[18] = 0x0fc19dc6; s2k[19] = 0x240ca1cc;
    s2k[20] = 0x2de92c6f; s2k[21] = 0x4a7484aa; s2k[22] = 0x5cb0a9dc; s2k[23] = 0x76f988da;
    s2k[24] = 0x983e5152; s2k[25] = 0xa831c66d; s2k[26] = 0xb00327c8; s2k[27] = 0xbf597fc7;
    s2k[28] = 0xc6e00bf3; s2k[29] = 0xd5a79147; s2k[30] = 0x06ca6351; s2k[31] = 0x14292967;
    s2k[32] = 0x27b70a85; s2k[33] = 0x2e1b2138; s2k[34] = 0x4d2c6dfc; s2k[35] = 0x53380d13;
    s2k[36] = 0x650a7354; s2k[37] = 0x766a0abb; s2k[38] = 0x81c2c92e; s2k[39] = 0x92722c85;
    s2k[40] = 0xa2bfe8a1; s2k[41] = 0xa81a664b; s2k[42] = 0xc24b8b70; s2k[43] = 0xc76c51a3;
    s2k[44] = 0xd192e819; s2k[45] = 0xd6990624; s2k[46] = 0xf40e3585; s2k[47] = 0x106aa070;
    s2k[48] = 0x19a4c116; s2k[49] = 0x1e376c08; s2k[50] = 0x2748774c; s2k[51] = 0x34b0bcb5;
    s2k[52] = 0x391c0cb3; s2k[53] = 0x4ed8aa4a; s2k[54] = 0x5b9cca4f; s2k[55] = 0x682e6ff3;
    s2k[56] = 0x748f82ee; s2k[57] = 0x78a5636f; s2k[58] = 0x84c87814; s2k[59] = 0x8cc70208;
    s2k[60] = 0x90befffa; s2k[61] = 0xa4506ceb; s2k[62] = 0xbef9a3f7; s2k[63] = 0xc67178f2;
    s2_ready = 1;
    return 0;
}

// ct-public: p
// s2w[0..16] = the 64 bytes at arena address p as big-endian 32-bit
// words: load64 is little-endian, so swap the bytes inside each half.
@span(p, 64)
fn ct_sha256_load(p: u64) -> u64 {
    let v = 0;
    v = load64(p + 0);
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff);
    s2w[0] = v & S2_M32;
    s2w[1] = v >> 32;
    v = load64(p + 8);
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff);
    s2w[2] = v & S2_M32;
    s2w[3] = v >> 32;
    v = load64(p + 16);
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff);
    s2w[4] = v & S2_M32;
    s2w[5] = v >> 32;
    v = load64(p + 24);
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff);
    s2w[6] = v & S2_M32;
    s2w[7] = v >> 32;
    v = load64(p + 32);
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff);
    s2w[8] = v & S2_M32;
    s2w[9] = v >> 32;
    v = load64(p + 40);
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff);
    s2w[10] = v & S2_M32;
    s2w[11] = v >> 32;
    v = load64(p + 48);
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff);
    s2w[12] = v & S2_M32;
    s2w[13] = v >> 32;
    v = load64(p + 56);
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff);
    s2w[14] = v & S2_M32;
    s2w[15] = v >> 32;
    return 0;
}

// One compression of the block in s2w[0..16] into s2h (s2w unchanged).
fn ct_sha256_w() -> u64 {
    let a = s2h[0] * 0x100000001;
    let b = s2h[1] * 0x100000001;
    let c = s2h[2] * 0x100000001;
    let d = s2h[3] * 0x100000001;
    let e = s2h[4] * 0x100000001;
    let f = s2h[5] * 0x100000001;
    let g = s2h[6] * 0x100000001;
    let h = s2h[7] * 0x100000001;
    let w0 = s2w[0];
    let w1 = s2w[1];
    let w2 = s2w[2];
    let w3 = s2w[3];
    let w4 = s2w[4];
    let w5 = s2w[5];
    let w6 = s2w[6];
    let w7 = s2w[7];
    let w8 = s2w[8];
    let w9 = s2w[9];
    let w10 = s2w[10];
    let w11 = s2w[11];
    let w12 = s2w[12];
    let w13 = s2w[13];
    let w14 = s2w[14];
    let w15 = s2w[15];
    let x = 0;
    let z = 0;
    let t = 0;
    let m0 = 0;
    let m1 = b ^ c;
    t = wadd(wadd(wadd(wadd(h, ((e >> 6) ^ (e >> 11)) ^ (e >> 25)), g ^ (e & (f ^ g))), 0x428a2f98), w0);
    m0 = a ^ b;
    d = (wadd(d, t) & S2_M32) * 0x100000001;
    h = (wadd(wadd(t, ((a >> 2) ^ (a >> 13)) ^ (a >> 22)), b ^ (m0 & m1)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(g, ((d >> 6) ^ (d >> 11)) ^ (d >> 25)), f ^ (d & (e ^ f))), 0x71374491), w1);
    m1 = h ^ a;
    c = (wadd(c, t) & S2_M32) * 0x100000001;
    g = (wadd(wadd(t, ((h >> 2) ^ (h >> 13)) ^ (h >> 22)), a ^ (m1 & m0)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(f, ((c >> 6) ^ (c >> 11)) ^ (c >> 25)), e ^ (c & (d ^ e))), 0xb5c0fbcf), w2);
    m0 = g ^ h;
    b = (wadd(b, t) & S2_M32) * 0x100000001;
    f = (wadd(wadd(t, ((g >> 2) ^ (g >> 13)) ^ (g >> 22)), h ^ (m0 & m1)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(e, ((b >> 6) ^ (b >> 11)) ^ (b >> 25)), d ^ (b & (c ^ d))), 0xe9b5dba5), w3);
    m1 = f ^ g;
    a = (wadd(a, t) & S2_M32) * 0x100000001;
    e = (wadd(wadd(t, ((f >> 2) ^ (f >> 13)) ^ (f >> 22)), g ^ (m1 & m0)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(d, ((a >> 6) ^ (a >> 11)) ^ (a >> 25)), c ^ (a & (b ^ c))), 0x3956c25b), w4);
    m0 = e ^ f;
    h = (wadd(h, t) & S2_M32) * 0x100000001;
    d = (wadd(wadd(t, ((e >> 2) ^ (e >> 13)) ^ (e >> 22)), f ^ (m0 & m1)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(c, ((h >> 6) ^ (h >> 11)) ^ (h >> 25)), b ^ (h & (a ^ b))), 0x59f111f1), w5);
    m1 = d ^ e;
    g = (wadd(g, t) & S2_M32) * 0x100000001;
    c = (wadd(wadd(t, ((d >> 2) ^ (d >> 13)) ^ (d >> 22)), e ^ (m1 & m0)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(b, ((g >> 6) ^ (g >> 11)) ^ (g >> 25)), a ^ (g & (h ^ a))), 0x923f82a4), w6);
    m0 = c ^ d;
    f = (wadd(f, t) & S2_M32) * 0x100000001;
    b = (wadd(wadd(t, ((c >> 2) ^ (c >> 13)) ^ (c >> 22)), d ^ (m0 & m1)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(a, ((f >> 6) ^ (f >> 11)) ^ (f >> 25)), h ^ (f & (g ^ h))), 0xab1c5ed5), w7);
    m1 = b ^ c;
    e = (wadd(e, t) & S2_M32) * 0x100000001;
    a = (wadd(wadd(t, ((b >> 2) ^ (b >> 13)) ^ (b >> 22)), c ^ (m1 & m0)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(h, ((e >> 6) ^ (e >> 11)) ^ (e >> 25)), g ^ (e & (f ^ g))), 0xd807aa98), w8);
    m0 = a ^ b;
    d = (wadd(d, t) & S2_M32) * 0x100000001;
    h = (wadd(wadd(t, ((a >> 2) ^ (a >> 13)) ^ (a >> 22)), b ^ (m0 & m1)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(g, ((d >> 6) ^ (d >> 11)) ^ (d >> 25)), f ^ (d & (e ^ f))), 0x12835b01), w9);
    m1 = h ^ a;
    c = (wadd(c, t) & S2_M32) * 0x100000001;
    g = (wadd(wadd(t, ((h >> 2) ^ (h >> 13)) ^ (h >> 22)), a ^ (m1 & m0)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(f, ((c >> 6) ^ (c >> 11)) ^ (c >> 25)), e ^ (c & (d ^ e))), 0x243185be), w10);
    m0 = g ^ h;
    b = (wadd(b, t) & S2_M32) * 0x100000001;
    f = (wadd(wadd(t, ((g >> 2) ^ (g >> 13)) ^ (g >> 22)), h ^ (m0 & m1)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(e, ((b >> 6) ^ (b >> 11)) ^ (b >> 25)), d ^ (b & (c ^ d))), 0x550c7dc3), w11);
    m1 = f ^ g;
    a = (wadd(a, t) & S2_M32) * 0x100000001;
    e = (wadd(wadd(t, ((f >> 2) ^ (f >> 13)) ^ (f >> 22)), g ^ (m1 & m0)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(d, ((a >> 6) ^ (a >> 11)) ^ (a >> 25)), c ^ (a & (b ^ c))), 0x72be5d74), w12);
    m0 = e ^ f;
    h = (wadd(h, t) & S2_M32) * 0x100000001;
    d = (wadd(wadd(t, ((e >> 2) ^ (e >> 13)) ^ (e >> 22)), f ^ (m0 & m1)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(c, ((h >> 6) ^ (h >> 11)) ^ (h >> 25)), b ^ (h & (a ^ b))), 0x80deb1fe), w13);
    m1 = d ^ e;
    g = (wadd(g, t) & S2_M32) * 0x100000001;
    c = (wadd(wadd(t, ((d >> 2) ^ (d >> 13)) ^ (d >> 22)), e ^ (m1 & m0)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(b, ((g >> 6) ^ (g >> 11)) ^ (g >> 25)), a ^ (g & (h ^ a))), 0x9bdc06a7), w14);
    m0 = c ^ d;
    f = (wadd(f, t) & S2_M32) * 0x100000001;
    b = (wadd(wadd(t, ((c >> 2) ^ (c >> 13)) ^ (c >> 22)), d ^ (m0 & m1)) & S2_M32) * 0x100000001;
    t = wadd(wadd(wadd(wadd(a, ((f >> 6) ^ (f >> 11)) ^ (f >> 25)), h ^ (f & (g ^ h))), 0xc19bf174), w15);
    m1 = b ^ c;
    e = (wadd(e, t) & S2_M32) * 0x100000001;
    a = (wadd(wadd(t, ((b >> 2) ^ (b >> 13)) ^ (b >> 22)), c ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w14 | (w14 << 32);
    z = w1 | (w1 << 32);
    w0 = ((((x >> 17) ^ (x >> 19)) ^ (w14 >> 10)) + w9 + (((z >> 7) ^ (z >> 18)) ^ (w1 >> 3)) + w0) & S2_M32;
    t = wadd(wadd(wadd(wadd(h, ((e >> 6) ^ (e >> 11)) ^ (e >> 25)), g ^ (e & (f ^ g))), 0xe49b69c1), w0);
    m0 = a ^ b;
    d = (wadd(d, t) & S2_M32) * 0x100000001;
    h = (wadd(wadd(t, ((a >> 2) ^ (a >> 13)) ^ (a >> 22)), b ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w15 | (w15 << 32);
    z = w2 | (w2 << 32);
    w1 = ((((x >> 17) ^ (x >> 19)) ^ (w15 >> 10)) + w10 + (((z >> 7) ^ (z >> 18)) ^ (w2 >> 3)) + w1) & S2_M32;
    t = wadd(wadd(wadd(wadd(g, ((d >> 6) ^ (d >> 11)) ^ (d >> 25)), f ^ (d & (e ^ f))), 0xefbe4786), w1);
    m1 = h ^ a;
    c = (wadd(c, t) & S2_M32) * 0x100000001;
    g = (wadd(wadd(t, ((h >> 2) ^ (h >> 13)) ^ (h >> 22)), a ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w0 | (w0 << 32);
    z = w3 | (w3 << 32);
    w2 = ((((x >> 17) ^ (x >> 19)) ^ (w0 >> 10)) + w11 + (((z >> 7) ^ (z >> 18)) ^ (w3 >> 3)) + w2) & S2_M32;
    t = wadd(wadd(wadd(wadd(f, ((c >> 6) ^ (c >> 11)) ^ (c >> 25)), e ^ (c & (d ^ e))), 0x0fc19dc6), w2);
    m0 = g ^ h;
    b = (wadd(b, t) & S2_M32) * 0x100000001;
    f = (wadd(wadd(t, ((g >> 2) ^ (g >> 13)) ^ (g >> 22)), h ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w1 | (w1 << 32);
    z = w4 | (w4 << 32);
    w3 = ((((x >> 17) ^ (x >> 19)) ^ (w1 >> 10)) + w12 + (((z >> 7) ^ (z >> 18)) ^ (w4 >> 3)) + w3) & S2_M32;
    t = wadd(wadd(wadd(wadd(e, ((b >> 6) ^ (b >> 11)) ^ (b >> 25)), d ^ (b & (c ^ d))), 0x240ca1cc), w3);
    m1 = f ^ g;
    a = (wadd(a, t) & S2_M32) * 0x100000001;
    e = (wadd(wadd(t, ((f >> 2) ^ (f >> 13)) ^ (f >> 22)), g ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w2 | (w2 << 32);
    z = w5 | (w5 << 32);
    w4 = ((((x >> 17) ^ (x >> 19)) ^ (w2 >> 10)) + w13 + (((z >> 7) ^ (z >> 18)) ^ (w5 >> 3)) + w4) & S2_M32;
    t = wadd(wadd(wadd(wadd(d, ((a >> 6) ^ (a >> 11)) ^ (a >> 25)), c ^ (a & (b ^ c))), 0x2de92c6f), w4);
    m0 = e ^ f;
    h = (wadd(h, t) & S2_M32) * 0x100000001;
    d = (wadd(wadd(t, ((e >> 2) ^ (e >> 13)) ^ (e >> 22)), f ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w3 | (w3 << 32);
    z = w6 | (w6 << 32);
    w5 = ((((x >> 17) ^ (x >> 19)) ^ (w3 >> 10)) + w14 + (((z >> 7) ^ (z >> 18)) ^ (w6 >> 3)) + w5) & S2_M32;
    t = wadd(wadd(wadd(wadd(c, ((h >> 6) ^ (h >> 11)) ^ (h >> 25)), b ^ (h & (a ^ b))), 0x4a7484aa), w5);
    m1 = d ^ e;
    g = (wadd(g, t) & S2_M32) * 0x100000001;
    c = (wadd(wadd(t, ((d >> 2) ^ (d >> 13)) ^ (d >> 22)), e ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w4 | (w4 << 32);
    z = w7 | (w7 << 32);
    w6 = ((((x >> 17) ^ (x >> 19)) ^ (w4 >> 10)) + w15 + (((z >> 7) ^ (z >> 18)) ^ (w7 >> 3)) + w6) & S2_M32;
    t = wadd(wadd(wadd(wadd(b, ((g >> 6) ^ (g >> 11)) ^ (g >> 25)), a ^ (g & (h ^ a))), 0x5cb0a9dc), w6);
    m0 = c ^ d;
    f = (wadd(f, t) & S2_M32) * 0x100000001;
    b = (wadd(wadd(t, ((c >> 2) ^ (c >> 13)) ^ (c >> 22)), d ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w5 | (w5 << 32);
    z = w8 | (w8 << 32);
    w7 = ((((x >> 17) ^ (x >> 19)) ^ (w5 >> 10)) + w0 + (((z >> 7) ^ (z >> 18)) ^ (w8 >> 3)) + w7) & S2_M32;
    t = wadd(wadd(wadd(wadd(a, ((f >> 6) ^ (f >> 11)) ^ (f >> 25)), h ^ (f & (g ^ h))), 0x76f988da), w7);
    m1 = b ^ c;
    e = (wadd(e, t) & S2_M32) * 0x100000001;
    a = (wadd(wadd(t, ((b >> 2) ^ (b >> 13)) ^ (b >> 22)), c ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w6 | (w6 << 32);
    z = w9 | (w9 << 32);
    w8 = ((((x >> 17) ^ (x >> 19)) ^ (w6 >> 10)) + w1 + (((z >> 7) ^ (z >> 18)) ^ (w9 >> 3)) + w8) & S2_M32;
    t = wadd(wadd(wadd(wadd(h, ((e >> 6) ^ (e >> 11)) ^ (e >> 25)), g ^ (e & (f ^ g))), 0x983e5152), w8);
    m0 = a ^ b;
    d = (wadd(d, t) & S2_M32) * 0x100000001;
    h = (wadd(wadd(t, ((a >> 2) ^ (a >> 13)) ^ (a >> 22)), b ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w7 | (w7 << 32);
    z = w10 | (w10 << 32);
    w9 = ((((x >> 17) ^ (x >> 19)) ^ (w7 >> 10)) + w2 + (((z >> 7) ^ (z >> 18)) ^ (w10 >> 3)) + w9) & S2_M32;
    t = wadd(wadd(wadd(wadd(g, ((d >> 6) ^ (d >> 11)) ^ (d >> 25)), f ^ (d & (e ^ f))), 0xa831c66d), w9);
    m1 = h ^ a;
    c = (wadd(c, t) & S2_M32) * 0x100000001;
    g = (wadd(wadd(t, ((h >> 2) ^ (h >> 13)) ^ (h >> 22)), a ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w8 | (w8 << 32);
    z = w11 | (w11 << 32);
    w10 = ((((x >> 17) ^ (x >> 19)) ^ (w8 >> 10)) + w3 + (((z >> 7) ^ (z >> 18)) ^ (w11 >> 3)) + w10) & S2_M32;
    t = wadd(wadd(wadd(wadd(f, ((c >> 6) ^ (c >> 11)) ^ (c >> 25)), e ^ (c & (d ^ e))), 0xb00327c8), w10);
    m0 = g ^ h;
    b = (wadd(b, t) & S2_M32) * 0x100000001;
    f = (wadd(wadd(t, ((g >> 2) ^ (g >> 13)) ^ (g >> 22)), h ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w9 | (w9 << 32);
    z = w12 | (w12 << 32);
    w11 = ((((x >> 17) ^ (x >> 19)) ^ (w9 >> 10)) + w4 + (((z >> 7) ^ (z >> 18)) ^ (w12 >> 3)) + w11) & S2_M32;
    t = wadd(wadd(wadd(wadd(e, ((b >> 6) ^ (b >> 11)) ^ (b >> 25)), d ^ (b & (c ^ d))), 0xbf597fc7), w11);
    m1 = f ^ g;
    a = (wadd(a, t) & S2_M32) * 0x100000001;
    e = (wadd(wadd(t, ((f >> 2) ^ (f >> 13)) ^ (f >> 22)), g ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w10 | (w10 << 32);
    z = w13 | (w13 << 32);
    w12 = ((((x >> 17) ^ (x >> 19)) ^ (w10 >> 10)) + w5 + (((z >> 7) ^ (z >> 18)) ^ (w13 >> 3)) + w12) & S2_M32;
    t = wadd(wadd(wadd(wadd(d, ((a >> 6) ^ (a >> 11)) ^ (a >> 25)), c ^ (a & (b ^ c))), 0xc6e00bf3), w12);
    m0 = e ^ f;
    h = (wadd(h, t) & S2_M32) * 0x100000001;
    d = (wadd(wadd(t, ((e >> 2) ^ (e >> 13)) ^ (e >> 22)), f ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w11 | (w11 << 32);
    z = w14 | (w14 << 32);
    w13 = ((((x >> 17) ^ (x >> 19)) ^ (w11 >> 10)) + w6 + (((z >> 7) ^ (z >> 18)) ^ (w14 >> 3)) + w13) & S2_M32;
    t = wadd(wadd(wadd(wadd(c, ((h >> 6) ^ (h >> 11)) ^ (h >> 25)), b ^ (h & (a ^ b))), 0xd5a79147), w13);
    m1 = d ^ e;
    g = (wadd(g, t) & S2_M32) * 0x100000001;
    c = (wadd(wadd(t, ((d >> 2) ^ (d >> 13)) ^ (d >> 22)), e ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w12 | (w12 << 32);
    z = w15 | (w15 << 32);
    w14 = ((((x >> 17) ^ (x >> 19)) ^ (w12 >> 10)) + w7 + (((z >> 7) ^ (z >> 18)) ^ (w15 >> 3)) + w14) & S2_M32;
    t = wadd(wadd(wadd(wadd(b, ((g >> 6) ^ (g >> 11)) ^ (g >> 25)), a ^ (g & (h ^ a))), 0x06ca6351), w14);
    m0 = c ^ d;
    f = (wadd(f, t) & S2_M32) * 0x100000001;
    b = (wadd(wadd(t, ((c >> 2) ^ (c >> 13)) ^ (c >> 22)), d ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w13 | (w13 << 32);
    z = w0 | (w0 << 32);
    w15 = ((((x >> 17) ^ (x >> 19)) ^ (w13 >> 10)) + w8 + (((z >> 7) ^ (z >> 18)) ^ (w0 >> 3)) + w15) & S2_M32;
    t = wadd(wadd(wadd(wadd(a, ((f >> 6) ^ (f >> 11)) ^ (f >> 25)), h ^ (f & (g ^ h))), 0x14292967), w15);
    m1 = b ^ c;
    e = (wadd(e, t) & S2_M32) * 0x100000001;
    a = (wadd(wadd(t, ((b >> 2) ^ (b >> 13)) ^ (b >> 22)), c ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w14 | (w14 << 32);
    z = w1 | (w1 << 32);
    w0 = ((((x >> 17) ^ (x >> 19)) ^ (w14 >> 10)) + w9 + (((z >> 7) ^ (z >> 18)) ^ (w1 >> 3)) + w0) & S2_M32;
    t = wadd(wadd(wadd(wadd(h, ((e >> 6) ^ (e >> 11)) ^ (e >> 25)), g ^ (e & (f ^ g))), 0x27b70a85), w0);
    m0 = a ^ b;
    d = (wadd(d, t) & S2_M32) * 0x100000001;
    h = (wadd(wadd(t, ((a >> 2) ^ (a >> 13)) ^ (a >> 22)), b ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w15 | (w15 << 32);
    z = w2 | (w2 << 32);
    w1 = ((((x >> 17) ^ (x >> 19)) ^ (w15 >> 10)) + w10 + (((z >> 7) ^ (z >> 18)) ^ (w2 >> 3)) + w1) & S2_M32;
    t = wadd(wadd(wadd(wadd(g, ((d >> 6) ^ (d >> 11)) ^ (d >> 25)), f ^ (d & (e ^ f))), 0x2e1b2138), w1);
    m1 = h ^ a;
    c = (wadd(c, t) & S2_M32) * 0x100000001;
    g = (wadd(wadd(t, ((h >> 2) ^ (h >> 13)) ^ (h >> 22)), a ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w0 | (w0 << 32);
    z = w3 | (w3 << 32);
    w2 = ((((x >> 17) ^ (x >> 19)) ^ (w0 >> 10)) + w11 + (((z >> 7) ^ (z >> 18)) ^ (w3 >> 3)) + w2) & S2_M32;
    t = wadd(wadd(wadd(wadd(f, ((c >> 6) ^ (c >> 11)) ^ (c >> 25)), e ^ (c & (d ^ e))), 0x4d2c6dfc), w2);
    m0 = g ^ h;
    b = (wadd(b, t) & S2_M32) * 0x100000001;
    f = (wadd(wadd(t, ((g >> 2) ^ (g >> 13)) ^ (g >> 22)), h ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w1 | (w1 << 32);
    z = w4 | (w4 << 32);
    w3 = ((((x >> 17) ^ (x >> 19)) ^ (w1 >> 10)) + w12 + (((z >> 7) ^ (z >> 18)) ^ (w4 >> 3)) + w3) & S2_M32;
    t = wadd(wadd(wadd(wadd(e, ((b >> 6) ^ (b >> 11)) ^ (b >> 25)), d ^ (b & (c ^ d))), 0x53380d13), w3);
    m1 = f ^ g;
    a = (wadd(a, t) & S2_M32) * 0x100000001;
    e = (wadd(wadd(t, ((f >> 2) ^ (f >> 13)) ^ (f >> 22)), g ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w2 | (w2 << 32);
    z = w5 | (w5 << 32);
    w4 = ((((x >> 17) ^ (x >> 19)) ^ (w2 >> 10)) + w13 + (((z >> 7) ^ (z >> 18)) ^ (w5 >> 3)) + w4) & S2_M32;
    t = wadd(wadd(wadd(wadd(d, ((a >> 6) ^ (a >> 11)) ^ (a >> 25)), c ^ (a & (b ^ c))), 0x650a7354), w4);
    m0 = e ^ f;
    h = (wadd(h, t) & S2_M32) * 0x100000001;
    d = (wadd(wadd(t, ((e >> 2) ^ (e >> 13)) ^ (e >> 22)), f ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w3 | (w3 << 32);
    z = w6 | (w6 << 32);
    w5 = ((((x >> 17) ^ (x >> 19)) ^ (w3 >> 10)) + w14 + (((z >> 7) ^ (z >> 18)) ^ (w6 >> 3)) + w5) & S2_M32;
    t = wadd(wadd(wadd(wadd(c, ((h >> 6) ^ (h >> 11)) ^ (h >> 25)), b ^ (h & (a ^ b))), 0x766a0abb), w5);
    m1 = d ^ e;
    g = (wadd(g, t) & S2_M32) * 0x100000001;
    c = (wadd(wadd(t, ((d >> 2) ^ (d >> 13)) ^ (d >> 22)), e ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w4 | (w4 << 32);
    z = w7 | (w7 << 32);
    w6 = ((((x >> 17) ^ (x >> 19)) ^ (w4 >> 10)) + w15 + (((z >> 7) ^ (z >> 18)) ^ (w7 >> 3)) + w6) & S2_M32;
    t = wadd(wadd(wadd(wadd(b, ((g >> 6) ^ (g >> 11)) ^ (g >> 25)), a ^ (g & (h ^ a))), 0x81c2c92e), w6);
    m0 = c ^ d;
    f = (wadd(f, t) & S2_M32) * 0x100000001;
    b = (wadd(wadd(t, ((c >> 2) ^ (c >> 13)) ^ (c >> 22)), d ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w5 | (w5 << 32);
    z = w8 | (w8 << 32);
    w7 = ((((x >> 17) ^ (x >> 19)) ^ (w5 >> 10)) + w0 + (((z >> 7) ^ (z >> 18)) ^ (w8 >> 3)) + w7) & S2_M32;
    t = wadd(wadd(wadd(wadd(a, ((f >> 6) ^ (f >> 11)) ^ (f >> 25)), h ^ (f & (g ^ h))), 0x92722c85), w7);
    m1 = b ^ c;
    e = (wadd(e, t) & S2_M32) * 0x100000001;
    a = (wadd(wadd(t, ((b >> 2) ^ (b >> 13)) ^ (b >> 22)), c ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w6 | (w6 << 32);
    z = w9 | (w9 << 32);
    w8 = ((((x >> 17) ^ (x >> 19)) ^ (w6 >> 10)) + w1 + (((z >> 7) ^ (z >> 18)) ^ (w9 >> 3)) + w8) & S2_M32;
    t = wadd(wadd(wadd(wadd(h, ((e >> 6) ^ (e >> 11)) ^ (e >> 25)), g ^ (e & (f ^ g))), 0xa2bfe8a1), w8);
    m0 = a ^ b;
    d = (wadd(d, t) & S2_M32) * 0x100000001;
    h = (wadd(wadd(t, ((a >> 2) ^ (a >> 13)) ^ (a >> 22)), b ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w7 | (w7 << 32);
    z = w10 | (w10 << 32);
    w9 = ((((x >> 17) ^ (x >> 19)) ^ (w7 >> 10)) + w2 + (((z >> 7) ^ (z >> 18)) ^ (w10 >> 3)) + w9) & S2_M32;
    t = wadd(wadd(wadd(wadd(g, ((d >> 6) ^ (d >> 11)) ^ (d >> 25)), f ^ (d & (e ^ f))), 0xa81a664b), w9);
    m1 = h ^ a;
    c = (wadd(c, t) & S2_M32) * 0x100000001;
    g = (wadd(wadd(t, ((h >> 2) ^ (h >> 13)) ^ (h >> 22)), a ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w8 | (w8 << 32);
    z = w11 | (w11 << 32);
    w10 = ((((x >> 17) ^ (x >> 19)) ^ (w8 >> 10)) + w3 + (((z >> 7) ^ (z >> 18)) ^ (w11 >> 3)) + w10) & S2_M32;
    t = wadd(wadd(wadd(wadd(f, ((c >> 6) ^ (c >> 11)) ^ (c >> 25)), e ^ (c & (d ^ e))), 0xc24b8b70), w10);
    m0 = g ^ h;
    b = (wadd(b, t) & S2_M32) * 0x100000001;
    f = (wadd(wadd(t, ((g >> 2) ^ (g >> 13)) ^ (g >> 22)), h ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w9 | (w9 << 32);
    z = w12 | (w12 << 32);
    w11 = ((((x >> 17) ^ (x >> 19)) ^ (w9 >> 10)) + w4 + (((z >> 7) ^ (z >> 18)) ^ (w12 >> 3)) + w11) & S2_M32;
    t = wadd(wadd(wadd(wadd(e, ((b >> 6) ^ (b >> 11)) ^ (b >> 25)), d ^ (b & (c ^ d))), 0xc76c51a3), w11);
    m1 = f ^ g;
    a = (wadd(a, t) & S2_M32) * 0x100000001;
    e = (wadd(wadd(t, ((f >> 2) ^ (f >> 13)) ^ (f >> 22)), g ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w10 | (w10 << 32);
    z = w13 | (w13 << 32);
    w12 = ((((x >> 17) ^ (x >> 19)) ^ (w10 >> 10)) + w5 + (((z >> 7) ^ (z >> 18)) ^ (w13 >> 3)) + w12) & S2_M32;
    t = wadd(wadd(wadd(wadd(d, ((a >> 6) ^ (a >> 11)) ^ (a >> 25)), c ^ (a & (b ^ c))), 0xd192e819), w12);
    m0 = e ^ f;
    h = (wadd(h, t) & S2_M32) * 0x100000001;
    d = (wadd(wadd(t, ((e >> 2) ^ (e >> 13)) ^ (e >> 22)), f ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w11 | (w11 << 32);
    z = w14 | (w14 << 32);
    w13 = ((((x >> 17) ^ (x >> 19)) ^ (w11 >> 10)) + w6 + (((z >> 7) ^ (z >> 18)) ^ (w14 >> 3)) + w13) & S2_M32;
    t = wadd(wadd(wadd(wadd(c, ((h >> 6) ^ (h >> 11)) ^ (h >> 25)), b ^ (h & (a ^ b))), 0xd6990624), w13);
    m1 = d ^ e;
    g = (wadd(g, t) & S2_M32) * 0x100000001;
    c = (wadd(wadd(t, ((d >> 2) ^ (d >> 13)) ^ (d >> 22)), e ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w12 | (w12 << 32);
    z = w15 | (w15 << 32);
    w14 = ((((x >> 17) ^ (x >> 19)) ^ (w12 >> 10)) + w7 + (((z >> 7) ^ (z >> 18)) ^ (w15 >> 3)) + w14) & S2_M32;
    t = wadd(wadd(wadd(wadd(b, ((g >> 6) ^ (g >> 11)) ^ (g >> 25)), a ^ (g & (h ^ a))), 0xf40e3585), w14);
    m0 = c ^ d;
    f = (wadd(f, t) & S2_M32) * 0x100000001;
    b = (wadd(wadd(t, ((c >> 2) ^ (c >> 13)) ^ (c >> 22)), d ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w13 | (w13 << 32);
    z = w0 | (w0 << 32);
    w15 = ((((x >> 17) ^ (x >> 19)) ^ (w13 >> 10)) + w8 + (((z >> 7) ^ (z >> 18)) ^ (w0 >> 3)) + w15) & S2_M32;
    t = wadd(wadd(wadd(wadd(a, ((f >> 6) ^ (f >> 11)) ^ (f >> 25)), h ^ (f & (g ^ h))), 0x106aa070), w15);
    m1 = b ^ c;
    e = (wadd(e, t) & S2_M32) * 0x100000001;
    a = (wadd(wadd(t, ((b >> 2) ^ (b >> 13)) ^ (b >> 22)), c ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w14 | (w14 << 32);
    z = w1 | (w1 << 32);
    w0 = ((((x >> 17) ^ (x >> 19)) ^ (w14 >> 10)) + w9 + (((z >> 7) ^ (z >> 18)) ^ (w1 >> 3)) + w0) & S2_M32;
    t = wadd(wadd(wadd(wadd(h, ((e >> 6) ^ (e >> 11)) ^ (e >> 25)), g ^ (e & (f ^ g))), 0x19a4c116), w0);
    m0 = a ^ b;
    d = (wadd(d, t) & S2_M32) * 0x100000001;
    h = (wadd(wadd(t, ((a >> 2) ^ (a >> 13)) ^ (a >> 22)), b ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w15 | (w15 << 32);
    z = w2 | (w2 << 32);
    w1 = ((((x >> 17) ^ (x >> 19)) ^ (w15 >> 10)) + w10 + (((z >> 7) ^ (z >> 18)) ^ (w2 >> 3)) + w1) & S2_M32;
    t = wadd(wadd(wadd(wadd(g, ((d >> 6) ^ (d >> 11)) ^ (d >> 25)), f ^ (d & (e ^ f))), 0x1e376c08), w1);
    m1 = h ^ a;
    c = (wadd(c, t) & S2_M32) * 0x100000001;
    g = (wadd(wadd(t, ((h >> 2) ^ (h >> 13)) ^ (h >> 22)), a ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w0 | (w0 << 32);
    z = w3 | (w3 << 32);
    w2 = ((((x >> 17) ^ (x >> 19)) ^ (w0 >> 10)) + w11 + (((z >> 7) ^ (z >> 18)) ^ (w3 >> 3)) + w2) & S2_M32;
    t = wadd(wadd(wadd(wadd(f, ((c >> 6) ^ (c >> 11)) ^ (c >> 25)), e ^ (c & (d ^ e))), 0x2748774c), w2);
    m0 = g ^ h;
    b = (wadd(b, t) & S2_M32) * 0x100000001;
    f = (wadd(wadd(t, ((g >> 2) ^ (g >> 13)) ^ (g >> 22)), h ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w1 | (w1 << 32);
    z = w4 | (w4 << 32);
    w3 = ((((x >> 17) ^ (x >> 19)) ^ (w1 >> 10)) + w12 + (((z >> 7) ^ (z >> 18)) ^ (w4 >> 3)) + w3) & S2_M32;
    t = wadd(wadd(wadd(wadd(e, ((b >> 6) ^ (b >> 11)) ^ (b >> 25)), d ^ (b & (c ^ d))), 0x34b0bcb5), w3);
    m1 = f ^ g;
    a = (wadd(a, t) & S2_M32) * 0x100000001;
    e = (wadd(wadd(t, ((f >> 2) ^ (f >> 13)) ^ (f >> 22)), g ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w2 | (w2 << 32);
    z = w5 | (w5 << 32);
    w4 = ((((x >> 17) ^ (x >> 19)) ^ (w2 >> 10)) + w13 + (((z >> 7) ^ (z >> 18)) ^ (w5 >> 3)) + w4) & S2_M32;
    t = wadd(wadd(wadd(wadd(d, ((a >> 6) ^ (a >> 11)) ^ (a >> 25)), c ^ (a & (b ^ c))), 0x391c0cb3), w4);
    m0 = e ^ f;
    h = (wadd(h, t) & S2_M32) * 0x100000001;
    d = (wadd(wadd(t, ((e >> 2) ^ (e >> 13)) ^ (e >> 22)), f ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w3 | (w3 << 32);
    z = w6 | (w6 << 32);
    w5 = ((((x >> 17) ^ (x >> 19)) ^ (w3 >> 10)) + w14 + (((z >> 7) ^ (z >> 18)) ^ (w6 >> 3)) + w5) & S2_M32;
    t = wadd(wadd(wadd(wadd(c, ((h >> 6) ^ (h >> 11)) ^ (h >> 25)), b ^ (h & (a ^ b))), 0x4ed8aa4a), w5);
    m1 = d ^ e;
    g = (wadd(g, t) & S2_M32) * 0x100000001;
    c = (wadd(wadd(t, ((d >> 2) ^ (d >> 13)) ^ (d >> 22)), e ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w4 | (w4 << 32);
    z = w7 | (w7 << 32);
    w6 = ((((x >> 17) ^ (x >> 19)) ^ (w4 >> 10)) + w15 + (((z >> 7) ^ (z >> 18)) ^ (w7 >> 3)) + w6) & S2_M32;
    t = wadd(wadd(wadd(wadd(b, ((g >> 6) ^ (g >> 11)) ^ (g >> 25)), a ^ (g & (h ^ a))), 0x5b9cca4f), w6);
    m0 = c ^ d;
    f = (wadd(f, t) & S2_M32) * 0x100000001;
    b = (wadd(wadd(t, ((c >> 2) ^ (c >> 13)) ^ (c >> 22)), d ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w5 | (w5 << 32);
    z = w8 | (w8 << 32);
    w7 = ((((x >> 17) ^ (x >> 19)) ^ (w5 >> 10)) + w0 + (((z >> 7) ^ (z >> 18)) ^ (w8 >> 3)) + w7) & S2_M32;
    t = wadd(wadd(wadd(wadd(a, ((f >> 6) ^ (f >> 11)) ^ (f >> 25)), h ^ (f & (g ^ h))), 0x682e6ff3), w7);
    m1 = b ^ c;
    e = (wadd(e, t) & S2_M32) * 0x100000001;
    a = (wadd(wadd(t, ((b >> 2) ^ (b >> 13)) ^ (b >> 22)), c ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w6 | (w6 << 32);
    z = w9 | (w9 << 32);
    w8 = ((((x >> 17) ^ (x >> 19)) ^ (w6 >> 10)) + w1 + (((z >> 7) ^ (z >> 18)) ^ (w9 >> 3)) + w8) & S2_M32;
    t = wadd(wadd(wadd(wadd(h, ((e >> 6) ^ (e >> 11)) ^ (e >> 25)), g ^ (e & (f ^ g))), 0x748f82ee), w8);
    m0 = a ^ b;
    d = (wadd(d, t) & S2_M32) * 0x100000001;
    h = (wadd(wadd(t, ((a >> 2) ^ (a >> 13)) ^ (a >> 22)), b ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w7 | (w7 << 32);
    z = w10 | (w10 << 32);
    w9 = ((((x >> 17) ^ (x >> 19)) ^ (w7 >> 10)) + w2 + (((z >> 7) ^ (z >> 18)) ^ (w10 >> 3)) + w9) & S2_M32;
    t = wadd(wadd(wadd(wadd(g, ((d >> 6) ^ (d >> 11)) ^ (d >> 25)), f ^ (d & (e ^ f))), 0x78a5636f), w9);
    m1 = h ^ a;
    c = (wadd(c, t) & S2_M32) * 0x100000001;
    g = (wadd(wadd(t, ((h >> 2) ^ (h >> 13)) ^ (h >> 22)), a ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w8 | (w8 << 32);
    z = w11 | (w11 << 32);
    w10 = ((((x >> 17) ^ (x >> 19)) ^ (w8 >> 10)) + w3 + (((z >> 7) ^ (z >> 18)) ^ (w11 >> 3)) + w10) & S2_M32;
    t = wadd(wadd(wadd(wadd(f, ((c >> 6) ^ (c >> 11)) ^ (c >> 25)), e ^ (c & (d ^ e))), 0x84c87814), w10);
    m0 = g ^ h;
    b = (wadd(b, t) & S2_M32) * 0x100000001;
    f = (wadd(wadd(t, ((g >> 2) ^ (g >> 13)) ^ (g >> 22)), h ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w9 | (w9 << 32);
    z = w12 | (w12 << 32);
    w11 = ((((x >> 17) ^ (x >> 19)) ^ (w9 >> 10)) + w4 + (((z >> 7) ^ (z >> 18)) ^ (w12 >> 3)) + w11) & S2_M32;
    t = wadd(wadd(wadd(wadd(e, ((b >> 6) ^ (b >> 11)) ^ (b >> 25)), d ^ (b & (c ^ d))), 0x8cc70208), w11);
    m1 = f ^ g;
    a = (wadd(a, t) & S2_M32) * 0x100000001;
    e = (wadd(wadd(t, ((f >> 2) ^ (f >> 13)) ^ (f >> 22)), g ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w10 | (w10 << 32);
    z = w13 | (w13 << 32);
    w12 = ((((x >> 17) ^ (x >> 19)) ^ (w10 >> 10)) + w5 + (((z >> 7) ^ (z >> 18)) ^ (w13 >> 3)) + w12) & S2_M32;
    t = wadd(wadd(wadd(wadd(d, ((a >> 6) ^ (a >> 11)) ^ (a >> 25)), c ^ (a & (b ^ c))), 0x90befffa), w12);
    m0 = e ^ f;
    h = (wadd(h, t) & S2_M32) * 0x100000001;
    d = (wadd(wadd(t, ((e >> 2) ^ (e >> 13)) ^ (e >> 22)), f ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w11 | (w11 << 32);
    z = w14 | (w14 << 32);
    w13 = ((((x >> 17) ^ (x >> 19)) ^ (w11 >> 10)) + w6 + (((z >> 7) ^ (z >> 18)) ^ (w14 >> 3)) + w13) & S2_M32;
    t = wadd(wadd(wadd(wadd(c, ((h >> 6) ^ (h >> 11)) ^ (h >> 25)), b ^ (h & (a ^ b))), 0xa4506ceb), w13);
    m1 = d ^ e;
    g = (wadd(g, t) & S2_M32) * 0x100000001;
    c = (wadd(wadd(t, ((d >> 2) ^ (d >> 13)) ^ (d >> 22)), e ^ (m1 & m0)) & S2_M32) * 0x100000001;
    x = w12 | (w12 << 32);
    z = w15 | (w15 << 32);
    w14 = ((((x >> 17) ^ (x >> 19)) ^ (w12 >> 10)) + w7 + (((z >> 7) ^ (z >> 18)) ^ (w15 >> 3)) + w14) & S2_M32;
    t = wadd(wadd(wadd(wadd(b, ((g >> 6) ^ (g >> 11)) ^ (g >> 25)), a ^ (g & (h ^ a))), 0xbef9a3f7), w14);
    m0 = c ^ d;
    f = (wadd(f, t) & S2_M32) * 0x100000001;
    b = (wadd(wadd(t, ((c >> 2) ^ (c >> 13)) ^ (c >> 22)), d ^ (m0 & m1)) & S2_M32) * 0x100000001;
    x = w13 | (w13 << 32);
    z = w0 | (w0 << 32);
    w15 = ((((x >> 17) ^ (x >> 19)) ^ (w13 >> 10)) + w8 + (((z >> 7) ^ (z >> 18)) ^ (w0 >> 3)) + w15) & S2_M32;
    t = wadd(wadd(wadd(wadd(a, ((f >> 6) ^ (f >> 11)) ^ (f >> 25)), h ^ (f & (g ^ h))), 0xc67178f2), w15);
    m1 = b ^ c;
    e = (wadd(e, t) & S2_M32) * 0x100000001;
    a = (wadd(wadd(t, ((b >> 2) ^ (b >> 13)) ^ (b >> 22)), c ^ (m1 & m0)) & S2_M32) * 0x100000001;
    s2h[0] = wadd(s2h[0], a) & S2_M32;
    s2h[1] = wadd(s2h[1], b) & S2_M32;
    s2h[2] = wadd(s2h[2], c) & S2_M32;
    s2h[3] = wadd(s2h[3], d) & S2_M32;
    s2h[4] = wadd(s2h[4], e) & S2_M32;
    s2h[5] = wadd(s2h[5], f) & S2_M32;
    s2h[6] = wadd(s2h[6], g) & S2_M32;
    s2h[7] = wadd(s2h[7], h) & S2_M32;
    return 0;
}

// One compression of s2blk into s2h (the contract secp256k1_sign's RFC 6979
// HMAC and x86_jit's driver rely on).
fn ct_sha256_block() -> u64 {
    let t = 0;
    while t < 16 fuel 16 {
        s2w[t] = (s2blk[4 * t] << 24) | (s2blk[4 * t + 1] << 16) | (s2blk[4 * t + 2] << 8) | s2blk[4 * t + 3];
        t = t + 1;
    }
    return ct_sha256_w();
}

// n bytes from arena address src to dst, 8 at a time (n public).
// ct-entry
// ct-public: dst src n
@trusted("copies n bytes between caller buffers src and dst") fn sha256_copy(dst: u64, src: u64, n: u64) -> u64 {
    let i = 0;
    while n - i >= 8 fuel 8 {
        store64(dst + i, load64(src + i));
        i = i + 8;
    }
    while i < n fuel 8 {
        store8(dst + i, load8(src + i));
        i = i + 1;
    }
    return 0;
}

// s2h += compress of the n whole 64-byte blocks at arena address p (n
// public): on the SHA-NI code when sha256_use_shani switched it on, else
// the tl0 rounds.
// ct-entry
// ct-public: p n
@modifies_assumed("x86_jit.tl's sha256 pages (SHA-NI and plain) store only through their arguments and their own stack (tests/jit_stores)") @trusted("compresses the n 64-byte blocks of caller memory at p, on the SHA-NI code through s2_jit_st (mapped by sha256_use_shani) or the tl0 rounds") fn sha256_blocks(p: u64, n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    if s2_jit_fn != 0 {
        let st = s2_jit_st;
        store64(st, s2h[0] | (s2h[1] << 32));
        store64(st + 8, s2h[2] | (s2h[3] << 32));
        store64(st + 16, s2h[4] | (s2h[5] << 32));
        store64(st + 24, s2h[6] | (s2h[7] << 32));
        store64(st + 288, n);
        // ct-trusted: the SHA-NI compression x86_jit.tl generates (straight-line
        // rounds, a block loop on the public count; tests/crypto/x86)
        call2(s2_jit_fn, st, p);
        let k = 0;
        while k < 4 fuel 4 {
            let v = load64(st + 8 * k);
            s2h[2 * k] = v & S2_M32;
            s2h[2 * k + 1] = v >> 32;
            k = k + 1;
        }
        return 0;
    }
    let i = 0;
    while i < n fuel 17179869184 {
        ct_sha256_load(p + 64 * i);
        ct_sha256_w();
        i = i + 1;
    }
    return 0;
}

// ct-reset: s2blk: a new message; s2blk's bytes below s2_fill (0 here) are written by sha256_update before sha256_final reads them, which pads the rest
// ct-entry
@total fn sha256_init() -> u64 {
    if s2_ready == 0 {
        // ct-trusted: the round constants
        sha256_consts();
    }
    s2h[0] = 0x6a09e667;
    s2h[1] = 0xbb67ae85;
    s2h[2] = 0x3c6ef372;
    s2h[3] = 0xa54ff53a;
    s2h[4] = 0x510e527f;
    s2h[5] = 0x9b05688c;
    s2h[6] = 0x1f83d9ab;
    s2h[7] = 0x5be0cd19;
    s2_fill = 0;
    s2_total = 0;
    return 0;
}

// ct-entry
// ct-public: addr len
@trusted("streams len caller bytes at addr through s2blk; s2_fill < 64 between calls (sha256_init zeroes it, each call leaves it below 64)") fn sha256_update(addr: u64, len: u64) -> u64 {
    s2_total = s2_total + len;
    let blk = bufaddr(s2blk);
    let i = 0;
    if s2_fill != 0 {
        // top up the partial block; if it stays partial, i = len below
        i = 64 - s2_fill;
        if len < i {
            i = len;
        }
        sha256_copy(blk + s2_fill, addr, i);
        s2_fill = s2_fill + i;
        if s2_fill < 64 {
            return 0;
        }
        sha256_blocks(blk, 1);
        s2_fill = 0;
    }
    // the buffer is empty: whole blocks straight from memory
    let nb = (len - i) / 64;
    sha256_blocks(addr + i, nb);
    i = i + 64 * nb;
    sha256_copy(blk, addr + i, len - i);
    s2_fill = len - i;
    return 0;
}

// The two 32-bit halves of v, each byte-reversed.
// ct-entry
@total fn sha256_bswap2(v: u64) -> u64 {
    let u = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff);
    return ((u & 0x0000ffff0000ffff) << 16) | ((u >> 16) & 0x0000ffff0000ffff);
}

// ct-entry
@trusted("pads s2blk from s2_fill < 64 (kept by sha256_init and sha256_update) and writes s2out") fn sha256_final() -> u64 {
    let blk = bufaddr(s2blk);
    store8(blk + s2_fill, 0x80);
    let z = s2_fill + 1;
    while (z & 7) != 0 fuel 8 {
        store8(blk + z, 0);
        z = z + 1;
    }
    while z < 64 fuel 8 {
        store64(blk + z, 0);
        z = z + 8;
    }
    if s2_fill >= 56 {
        sha256_blocks(blk, 1);
        z = 0;
        while z < 56 fuel 7 {
            store64(blk + z, 0);
            z = z + 8;
        }
    }
    // the bit length, big-endian: byte-reverse both halves, swap them
    let bits = sha256_bswap2(s2_total * 8);
    store64(blk + 56, ((bits & S2_M32) << 32) | (bits >> 32));
    sha256_blocks(blk, 1);
    let out = bufaddr(s2out);
    store64(out, sha256_bswap2(s2h[0] | (s2h[1] << 32)));
    store64(out + 8, sha256_bswap2(s2h[2] | (s2h[3] << 32)));
    store64(out + 16, sha256_bswap2(s2h[4] | (s2h[5] << 32)));
    store64(out + 24, sha256_bswap2(s2h[6] | (s2h[7] << 32)));
    return 0;
}

// ct-entry
// ct-public: addr len
@total fn sha256_mem(addr: u64, len: u64) -> u64 {
    sha256_init();
    sha256_update(addr, len);
    return sha256_final();
}

@total @span(src, n, dst, 32) fn sha256_to(src: u64, n: u64, dst: u64) -> u64 {
    sha256_mem(src, n);
    let out = bufaddr(s2out);
    store64(dst, load64(out));
    store64(dst + 8, load64(out + 8));
    store64(dst + 16, load64(out + 16));
    store64(dst + 24, load64(out + 24));
    return 0;
}
