// SHA-512 (FIPS 180-4) in tl0: for Ed25519 (crypto/ed25519.tl), the
// commonware p2p identity signatures of Tempo validators.
//
// Build: crypto/sha512.tl YOURS.tl (needs nothing else).
// API (lengths public, data may be secret):
//   sha512_mem(addr, len)       hash len bytes at an arena address; the
//                               digest lands in s5out[0..64] (bytes)
//   sha512_to(src, n, dst)      same, then stores the 64 digest bytes at
//                               arena address dst; returns 0
//   Streaming over pieces: sha512_init(); sha512_update(addr, len) and
//   sha512_byte(b) any number of times; sha512_final() (digest in s5out).
// Words are full 64-bit values; additions wrap (wadd), as the standard
// says. ct_s5_block has no branches and only loop-counter indices.
// Names are prefixed s5 / sha512_.

var s5k: [u64; 80];
var s5h: [u64; 8];
var s5w: [u64; 80];
var s5blk: [u8; 128];
var s5out: [u8; 64];
// ct-public: buffer fill, length and setup flag
@range(127) var s5_fill: u64;
// ct-public: total
var s5_total: u64;
// ct-public: ready
var s5_ready: u64;

@total fn s5_consts() -> u64 {
    s5k[0] = 0x428a2f98d728ae22; s5k[1] = 0x7137449123ef65cd;
    s5k[2] = 0xb5c0fbcfec4d3b2f; s5k[3] = 0xe9b5dba58189dbbc;
    s5k[4] = 0x3956c25bf348b538; s5k[5] = 0x59f111f1b605d019;
    s5k[6] = 0x923f82a4af194f9b; s5k[7] = 0xab1c5ed5da6d8118;
    s5k[8] = 0xd807aa98a3030242; s5k[9] = 0x12835b0145706fbe;
    s5k[10] = 0x243185be4ee4b28c; s5k[11] = 0x550c7dc3d5ffb4e2;
    s5k[12] = 0x72be5d74f27b896f; s5k[13] = 0x80deb1fe3b1696b1;
    s5k[14] = 0x9bdc06a725c71235; s5k[15] = 0xc19bf174cf692694;
    s5k[16] = 0xe49b69c19ef14ad2; s5k[17] = 0xefbe4786384f25e3;
    s5k[18] = 0x0fc19dc68b8cd5b5; s5k[19] = 0x240ca1cc77ac9c65;
    s5k[20] = 0x2de92c6f592b0275; s5k[21] = 0x4a7484aa6ea6e483;
    s5k[22] = 0x5cb0a9dcbd41fbd4; s5k[23] = 0x76f988da831153b5;
    s5k[24] = 0x983e5152ee66dfab; s5k[25] = 0xa831c66d2db43210;
    s5k[26] = 0xb00327c898fb213f; s5k[27] = 0xbf597fc7beef0ee4;
    s5k[28] = 0xc6e00bf33da88fc2; s5k[29] = 0xd5a79147930aa725;
    s5k[30] = 0x06ca6351e003826f; s5k[31] = 0x142929670a0e6e70;
    s5k[32] = 0x27b70a8546d22ffc; s5k[33] = 0x2e1b21385c26c926;
    s5k[34] = 0x4d2c6dfc5ac42aed; s5k[35] = 0x53380d139d95b3df;
    s5k[36] = 0x650a73548baf63de; s5k[37] = 0x766a0abb3c77b2a8;
    s5k[38] = 0x81c2c92e47edaee6; s5k[39] = 0x92722c851482353b;
    s5k[40] = 0xa2bfe8a14cf10364; s5k[41] = 0xa81a664bbc423001;
    s5k[42] = 0xc24b8b70d0f89791; s5k[43] = 0xc76c51a30654be30;
    s5k[44] = 0xd192e819d6ef5218; s5k[45] = 0xd69906245565a910;
    s5k[46] = 0xf40e35855771202a; s5k[47] = 0x106aa07032bbd1b8;
    s5k[48] = 0x19a4c116b8d2d0c8; s5k[49] = 0x1e376c085141ab53;
    s5k[50] = 0x2748774cdf8eeb99; s5k[51] = 0x34b0bcb5e19b48a8;
    s5k[52] = 0x391c0cb3c5c95a63; s5k[53] = 0x4ed8aa4ae3418acb;
    s5k[54] = 0x5b9cca4f7763e373; s5k[55] = 0x682e6ff3d6b2b8a3;
    s5k[56] = 0x748f82ee5defb2fc; s5k[57] = 0x78a5636f43172f60;
    s5k[58] = 0x84c87814a1f0ab72; s5k[59] = 0x8cc702081a6439ec;
    s5k[60] = 0x90befffa23631e28; s5k[61] = 0xa4506cebde82bde9;
    s5k[62] = 0xbef9a3f7b2c67915; s5k[63] = 0xc67178f2e372532b;
    s5k[64] = 0xca273eceea26619c; s5k[65] = 0xd186b8c721c0c207;
    s5k[66] = 0xeada7dd6cde0eb1e; s5k[67] = 0xf57d4f7fee6ed178;
    s5k[68] = 0x06f067aa72176fba; s5k[69] = 0x0a637dc5a2c898a6;
    s5k[70] = 0x113f9804bef90dae; s5k[71] = 0x1b710b35131c471b;
    s5k[72] = 0x28db77f523047d84; s5k[73] = 0x32caab7b40c72493;
    s5k[74] = 0x3c9ebe0a15c9bebc; s5k[75] = 0x431d67c49c100d4c;
    s5k[76] = 0x4cc5d4becb3e42b6; s5k[77] = 0x597f299cfc657e2a;
    s5k[78] = 0x5fcb6fab3ad6faec; s5k[79] = 0x6c44198c4a475817;
    s5_ready = 1;
    return 0;
}

// One compression of s5blk into s5h.
fn ct_s5_block() -> u64 {
    let t = 0;
    while t < 16 fuel 16 {
        let hi = (s5blk[8 * t] << 24) | (s5blk[8 * t + 1] << 16) | (s5blk[8 * t + 2] << 8) | s5blk[8 * t + 3];
        let lo = (s5blk[8 * t + 4] << 24) | (s5blk[8 * t + 5] << 16) | (s5blk[8 * t + 6] << 8) | s5blk[8 * t + 7];
        s5w[t] = (hi << 32) | lo;
        t = t + 1;
    }
    while t < 80 fuel 64 {
        let x = s5w[t - 15];
        let y = s5w[t - 2];
        let s0 = rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7);
        let s1 = rotr(y, 19) ^ rotr(y, 61) ^ (y >> 6);
        s5w[t] = wadd(wadd(s5w[t - 16], s0), wadd(s5w[t - 7], s1));
        t = t + 1;
    }
    let a = s5h[0];
    let b = s5h[1];
    let c = s5h[2];
    let d = s5h[3];
    let e = s5h[4];
    let f = s5h[5];
    let g = s5h[6];
    let h = s5h[7];
    let i = 0;
    while i < 80 fuel 80 {
        let bs1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        let ch = (e & f) ^ ((e ^ 18446744073709551615) & g);
        let t1 = wadd(wadd(wadd(h, bs1), wadd(ch, s5k[i])), s5w[i]);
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
    s5h[0] = wadd(s5h[0], a);
    s5h[1] = wadd(s5h[1], b);
    s5h[2] = wadd(s5h[2], c);
    s5h[3] = wadd(s5h[3], d);
    s5h[4] = wadd(s5h[4], e);
    s5h[5] = wadd(s5h[5], f);
    s5h[6] = wadd(s5h[6], g);
    s5h[7] = wadd(s5h[7], h);
    return 0;
}

// ct-reset: s5blk: a new message; s5blk's bytes below s5_fill (0 here) are written by sha512_update or sha512_byte before sha512_final reads them, which pads the rest
// ct-entry
@total fn sha512_init() -> u64 {
    if s5_ready == 0 {
        // ct-trusted: the round constants
        s5_consts();
    }
    s5h[0] = 0x6a09e667f3bcc908;
    s5h[1] = 0xbb67ae8584caa73b;
    s5h[2] = 0x3c6ef372fe94f82b;
    s5h[3] = 0xa54ff53a5f1d36f1;
    s5h[4] = 0x510e527fade682d1;
    s5h[5] = 0x9b05688c2b3e6c1f;
    s5h[6] = 0x1f83d9abfb41bd6b;
    s5h[7] = 0x5be0cd19137e2179;
    s5_fill = 0;
    s5_total = 0;
    return 0;
}

// ct-entry
@pre(b <= 255)
fn sha512_byte(b: u64) -> u64 {
    s5blk[s5_fill] = b;
    if s5_fill == 127 {
        ct_s5_block();
        s5_fill = 0;
    } else {
        s5_fill = s5_fill + 1;
    }
    // ct-declassify: the total length is public (wadd: under 2^61 bytes, no wrap)
    s5_total = wadd(s5_total, 1);
    return 0;
}

// ct-entry
// ct-public: addr len
@span(addr, len) @pre(len <= 1099511627776)
fn sha512_update(addr: u64, len: u64) -> u64 {
    let i = 0;
    while i < len fuel 1099511627776 {
        s5blk[s5_fill] = load8(addr + i);
        if s5_fill == 127 {
            ct_s5_block();
            s5_fill = 0;
        } else {
            s5_fill = s5_fill + 1;
        }
        i = i + 1;
    }
    // ct-declassify: the total length is public (wadd: under 2^61 bytes, no wrap)
    s5_total = wadd(s5_total, len);
    return 0;
}

// Messages are below 2^61 bytes, so the 128-bit length's top 64 bits are 0.
// ct-entry
fn sha512_final() -> u64 {
    let bits = wmul(s5_total, 8);
    let p = s5_fill;
    s5blk[p] = 0x80;
    p = p + 1;
    if p > 112 {
        while p < 128 fuel 128 {
            s5blk[p] = 0;
            p = p + 1;
        }
        ct_s5_block();
        p = 0;
    }
    while p < 120 fuel 128 {
        s5blk[p] = 0;
        p = p + 1;
    }
    s5_fill = 0;
    let k = 0;
    while k < 8 fuel 8 {
        s5blk[120 + k] = (bits >> (56 - 8 * k)) & 255;
        k = k + 1;
    }
    ct_s5_block();
    let j = 0;
    while j < 64 fuel 64 {
        s5out[j] = (s5h[j >> 3] >> (56 - 8 * (j & 7))) & 255;
        j = j + 1;
    }
    return 0;
}

// ct-entry
// ct-public: addr len
@span(addr, len) @pre(len <= 1099511627776)
fn sha512_mem(addr: u64, len: u64) -> u64 {
    sha512_init();
    sha512_update(addr, len);
    return sha512_final();
}

@span(src, n, dst, 64) @pre(n <= 1099511627776)
fn sha512_to(src: u64, n: u64, dst: u64) -> u64 {
    sha512_mem(src, n);
    let i = 0;
    while i < 64 fuel 64 {
        store8(dst + i, s5out[i]);
        i = i + 1;
    }
    return 0;
}
