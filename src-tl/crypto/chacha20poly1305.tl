// ChaCha20-Poly1305 AEAD (RFC 8439, IETF 96-bit nonce, 32-bit block
// counter) in tl0: the record cipher of commonware-stream's encrypted
// transport (commonware-cryptography ChaCha20Poly1305: one key per direction,
// a 96-bit little-endian message counter as the nonce, 16-byte tags).
//
// Build: crypto/chacha20poly1305.tl YOURS.tl (needs nothing else).
// API (arena addresses; lengths public, keys and data secret):
//   cp_seal(key, nonce, aad, aad_n, pt, n, out, tag) -> n + 16
//       out[0..n] = ciphertext, tag[0..16] = tag; out may equal pt, and
//       tag = out + n gives the wire form ciphertext || tag.
//   cp_open(key, nonce, aad, aad_n, ct, m, tag, out) -> m, or CP_FAIL
//       m bytes of ciphertext and their 16-byte tag; on a bad tag nothing
//       is decrypted and out[0..m] is zeroed. The tag compare is constant
//       time.
//   Lengths (n, m, aad_n) are at most CP_NMAX, a record's cap (@pre).
//   cp_chacha20(key, nonce, counter, src, n, dst)  RFC 8439 2.4 stream
//   cp_block(key, nonce, counter, dst)             one 64-byte block
//   cp_poly1305(key, msg, n, dst)                  RFC 8439 2.5 MAC
// Words are u64 holding 32-bit values (additions masked to 32 bits);
// Poly1305 runs on five 26-bit limbs (no 64x64 multiply needed: products
// stay below 2^60). Every ct_ function passes ctlint: no branches, loop
// counters bounded by public values, only public indices and addresses.

const CP_M32 = 4294967295;
const CP_M26 = 67108863;
const CP_FAIL = 18446744073709551615;
// The longest plaintext, ciphertext or aad a call takes: net/peers.tl's
// NP_OCAP (16 MiB + 64 KiB, a member's outbound buffer, which holds its
// largest record), so every loop over a length runs a bounded number of
// times. CP_GMAX: its 256-byte groups of four ChaCha20 blocks
// (CP_NMAX / 256); CP_HMAX: its 1 KiB groups of sixteen (CP_NMAX / 1024);
// CP_BMAX: its 16-byte Poly1305 blocks (CP_NMAX / 16); CP_PMAX: their
// groups of eight (CP_BMAX / 8).
const CP_NMAX = 16842752;
const CP_GMAX = 65792;
const CP_HMAX = 16448;
const CP_BMAX = 1052672;
const CP_PMAX = 131584;
// What one call into chacha_jit.tl's generated pages runs on its longest
// path, for T >= 1 trips of the page's loop (T: the count in rsi, the
// loop's counter): the consts ct_cc_jcall's, ct_py_jcall's, ct_cc16_jcall's
// and ct_pz_jcall's @jit forms are written in, each its page's decoded
// bound. crypto/jit_bound_cp.tl
// decodes each page at setup (cp_use_jit) and halts unless it is within
// them; tests/jit_bound checks them tight and measures them.
//   CP_CC_C + CP_CC_K * T      the ChaCha20 page, T = ng groups of four
//                              blocks
//   CP_PY_C + CP_PY_K * T      the Poly1305 page, T = nb 16-byte blocks
//   CP_CC16_C + CP_CC16_K * T  the 16-block ChaCha20 page, T = n16 groups
//                              of sixteen blocks
//   CP_PZ_C + CP_PZ_K * T      the IFMA Poly1305 page, ng groups of eight
//                              blocks: its loop runs T = ng - 1 trips (the
//                              last group after it), so the form in ng
//                              holds with one trip to spare
const CP_CC_C = 11;
const CP_CC_K = 329;
const CP_PY_C = 25;
const CP_PY_K = 41;
const CP_CC16_C = 8;
const CP_CC16_K = 1093;
const CP_PZ_C = 508;
const CP_PZ_K = 61;

var cp_in: [u64; 16];
var cp_x: [u64; 16];
var cp_ks: [u8; 64];
// Poly1305 limbs: r clamped below 2^26; h partially reduced, each limb below
// 2^26 plus a small carry (ct_cp_poly_block's h1, cp_jtag's top limb below
// 5 * 2^24), so the limb products stay below 2^59.
@range(67108863) var cp_r: [u64; 5];
@range(134217727) var cp_h: [u64; 5];
var cp_pads: [u64; 4];
var cp_pb: [u8; 17];
var cp_tag: [u8; 16];
var cp_otk: [u8; 32];
// Generated code (crypto/chacha_jit.tl's cp_use_jit; 0: the tl0 rounds):
// cp_jit_cc four ChaCha20 blocks at a time, cp_jit_cc16 sixteen (0: four
// only), cp_jit_py Poly1305 blocks (radix 2^64, plain x86-64), cp_jit_pz
// eight Poly1305 blocks at a time on AVX-512 IFMA (0: cp_jit_py only).
// ct-public: cp_jit_cc
var cp_jit_cc: u64;
// ct-public: cp_jit_cc16
var cp_jit_cc16: u64;
// ct-public: cp_jit_py
var cp_jit_py: u64;
// ct-public: cp_jit_pz
var cp_jit_pz: u64;
// cp_jfeed runs cp_jit_pz on runs of at least this many 16-byte blocks
// (it derives r^2..r^8 on each call, about 150 cycles, and sums its lanes).
const CP_PZMIN = 32;
var cp_jctl: [u8; 384];
var cp_jks: [u8; 256];
var cp_jz: [u8; 256];
var cp_jpc: [u8; 384];
var cp_jpb: [u8; 16];

// ChaCha20 state from key (32 bytes), counter and nonce (12 bytes).
// ct-public: key nonce ctr
@span(key, 32, nonce, 12)
fn ct_cp_setup(key: u64, nonce: u64, ctr: u64) -> u64 {
    cp_in[0] = 0x61707865;
    cp_in[1] = 0x3320646e;
    cp_in[2] = 0x79622d32;
    cp_in[3] = 0x6b206574;
    let i = 0;
    while i < 8 fuel 8 {
        let a = key + 4 * i;
        cp_in[4 + i] = load8(a) | (load8(a + 1) << 8) | (load8(a + 2) << 16) | (load8(a + 3) << 24);
        i = i + 1;
    }
    cp_in[12] = ctr & CP_M32;
    let j = 0;
    while j < 3 fuel 3 {
        let b = nonce + 4 * j;
        cp_in[13 + j] = load8(b) | (load8(b + 1) << 8) | (load8(b + 2) << 16) | (load8(b + 3) << 24);
        j = j + 1;
    }
    return 0;
}

// 32-bit x rotated left by n, 1 <= n <= 31.
// ct-public: n
@pre(n >= 1 && n <= 31)
fn ct_cp_rotl(x: u64, n: u64) -> u64 {
    return ((x << n) | (x >> (32 - n))) & CP_M32;
}

// ct-public: a b c d
@pre(a < 16 && b < 16 && c < 16 && d < 16)
fn ct_cp_qr(a: u64, b: u64, c: u64, d: u64) -> u64 {
    let xa = cp_x[a];
    let xb = cp_x[b];
    let xc = cp_x[c];
    let xd = cp_x[d];
    xa = wadd(xa, xb) & CP_M32;
    xd = ct_cp_rotl(xd ^ xa, 16);
    xc = wadd(xc, xd) & CP_M32;
    xb = ct_cp_rotl(xb ^ xc, 12);
    xa = wadd(xa, xb) & CP_M32;
    xd = ct_cp_rotl(xd ^ xa, 8);
    xc = wadd(xc, xd) & CP_M32;
    xb = ct_cp_rotl(xb ^ xc, 7);
    cp_x[a] = xa;
    cp_x[b] = xb;
    cp_x[c] = xc;
    cp_x[d] = xd;
    return 0;
}

// The block of cp_in (20 rounds) into cp_ks as 64 bytes.
fn ct_cp_core() -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        cp_x[i] = cp_in[i];
        i = i + 1;
    }
    let r = 0;
    while r < 10 fuel 10 {
        ct_cp_qr(0, 4, 8, 12);
        ct_cp_qr(1, 5, 9, 13);
        ct_cp_qr(2, 6, 10, 14);
        ct_cp_qr(3, 7, 11, 15);
        ct_cp_qr(0, 5, 10, 15);
        ct_cp_qr(1, 6, 11, 12);
        ct_cp_qr(2, 7, 8, 13);
        ct_cp_qr(3, 4, 9, 14);
        r = r + 1;
    }
    let k = 0;
    while k < 16 fuel 16 {
        let v = wadd(cp_x[k], cp_in[k]) & CP_M32;
        cp_ks[4 * k] = v & 255;
        cp_ks[4 * k + 1] = (v >> 8) & 255;
        cp_ks[4 * k + 2] = (v >> 16) & 255;
        cp_ks[4 * k + 3] = v >> 24;
        k = k + 1;
    }
    return 0;
}

// dst[0..k] = src[0..k] ^ keystream, k <= 64.
// ct-entry (not ct_: its loop bounds test the public length twice)
// ct-public: src dst k
@span(src, k, dst, k)
fn cp_xor(src: u64, dst: u64, k: u64) -> u64 {
    let i = 0;
    while i < k && i < 64 fuel 64 {
        store8(dst + i, load8(src + i) ^ cp_ks[i]);
        i = i + 1;
    }
    return 0;
}

// ChaCha20 over n bytes from block counter ctr (state already set up).
// ct-entry
// ct-public: ctr src n dst
@span(src, n, dst, n) @pre(n <= CP_NMAX)
fn cp_stream(ctr: u64, src: u64, n: u64, dst: u64) -> u64 {
    if cp_jit_cc != 0 {
        return cp_jstream(ctr, src, n, dst);
    }
    let p = 0;
    let c = ctr;
    while p < n fuel 2199023255552 {
        cp_in[12] = c & CP_M32;
        ct_cp_core();
        if n - p < 64 {
            cp_xor(src + p, dst + p, n - p);
        } else {
            cp_xor(src + p, dst + p, 64);
        }
        p = p + 64;
        c = wadd(c, 1);
    }
    return 0;
}

// The lane counter offsets and step cj_cc_build's code reads from cp_jctl,
// and cj_cc16_build's: the dwords 0..15 at 256, 16 at 320.
fn cp_jinit() -> u64 {
    let c = bufaddr(cp_jctl);
    let i = 0;
    while i < 4 fuel 4 {
        store64(c + 128 + 16 * i, i);
        store64(c + 136 + 16 * i, 0);
        store64(c + 192 + 16 * i, 4);
        store64(c + 200 + 16 * i, 0);
        i = i + 1;
    }
    let j = 0;
    while j < 8 fuel 8 {
        store64(c + 256 + 8 * j, (2 * j) | ((2 * j + 1) << 32));
        j = j + 1;
    }
    store64(c + 320, 16);
    return 0;
}

// The constants cj_pz_build's code reads from cp_jpc: 2^44 - 1 at 64,
// 2^42 - 1 at 72, 2^40 at 80, 1 at 88 (cp_jtag leaves them as they are).
fn cp_jpinit() -> u64 {
    let c = bufaddr(cp_jpc);
    store64(c + 64, 17592186044415);
    store64(c + 72, 4398046511103);
    store64(c + 80, 1099511627776);
    store64(c + 88, 1);
    return 0;
}

// The world seam of the generated code (tl0c/det.tl): the two calls into
// it, one kernel each.
world chacha_jit { jit: ct_cc_jcall, ct_py_jcall; }

// The generated code, the only calls into it, one kernel each:
// ct_cc_jcall runs the ChaCha20 kernel (cp_jit_cc) on the control block c
// (cp_jctl), ng groups of four blocks; ct_cc16_jcall the 16-block one
// (cp_jit_cc16) on c, n16 groups of sixteen; ct_py_jcall runs the Poly1305
// kernel (cp_jit_py) on c (cp_jpc), nb 16-byte blocks from the address in
// its word 6; ct_pz_jcall the IFMA one (cp_jit_pz) on c, ng groups of eight.
// ct-public: c ng
@jit(CP_CC_C + CP_CC_K * ng, "the ChaCha20 page runs ng trips of its loop (rcx = rsi = ng >= 1, the @pre; sub rcx, 1; jnz at its bottom), checked at setup (jit_bound_cp.tl jb_build_cc)") @trusted("calls chacha_jit.tl's generated ChaCha20 code (cp_jit_cc, cj_cc_build): reads the control block c (cp_jctl) and the 256 ng bytes at its src and writes the 256 ng bytes at its dst") @pre(ng >= 1 && ng <= CP_GMAX)
fn ct_cc_jcall(c: u64, ng: u64) -> u64 {
    // ct-trusted: generated code (chacha_jit.tl), constant time by construction
    return call2(cp_jit_cc, c, ng);
}

// ct-public: c nb
@jit(CP_PY_C + CP_PY_K * nb, "the Poly1305 page runs nb trips of its loop (rcx = rsi = nb >= 1, the @pre; sub rcx, 1; jnz at its bottom), checked at setup (jit_bound_cp.tl jb_build_py)") @trusted("calls chacha_jit.tl's generated Poly1305 code (cp_jit_py, cj_py_build): updates the accumulator in c (cp_jpc) and reads the 16 nb bytes at the address in its word 6") @pre(nb >= 1 && nb <= CP_BMAX)
fn ct_py_jcall(c: u64, nb: u64) -> u64 {
    // ct-trusted: generated code (chacha_jit.tl), constant time by construction
    return call2(cp_jit_py, c, nb);
}

// ct-public: c n16
@jit(CP_CC16_C + CP_CC16_K * n16, "the 16-block ChaCha20 page runs n16 trips of its loop (rcx = rsi = n16 >= 1, the @pre; sub rcx, 1; jnz at its bottom), checked at setup (jit_bound_cp.tl jb_build_cc16)") @trusted("calls chacha_jit.tl's generated 16-block ChaCha20 code (cp_jit_cc16, cj_cc16_build): reads the control block c (cp_jctl) and the 1024 n16 bytes at its src and writes the 1024 n16 bytes at its dst") @pre(n16 >= 1 && n16 <= CP_HMAX)
fn ct_cc16_jcall(c: u64, n16: u64) -> u64 {
    // ct-trusted: generated code (chacha_jit.tl), constant time by construction
    return call2(cp_jit_cc16, c, n16);
}

// ct-public: c ng
@jit(CP_PZ_C + CP_PZ_K * ng, "the IFMA Poly1305 page runs ng - 1 trips of its loop (rcx = rsi - 1, skipped when 0 by a jz before it; sub rcx, 1; jnz at its bottom) and the last group after it, checked at setup (jit_bound_cp.tl jb_build_pz)") @trusted("calls chacha_jit.tl's generated IFMA Poly1305 code (cp_jit_pz, cj_pz_build): updates the accumulator and the scratch at 104..320 in c (cp_jpc) and reads the 128 ng bytes at the address in its word 6") @pre(ng >= 1 && ng <= CP_PMAX)
fn ct_pz_jcall(c: u64, ng: u64) -> u64 {
    // ct-trusted: generated code (chacha_jit.tl), constant time by construction
    return call2(cp_jit_pz, c, ng);
}

// ng >= 1 groups of four blocks from block counter ctr (state in cp_in):
// dst[0..256 ng] = src[0..256 ng] ^ keystream.
// ct-public: ctr src dst ng
@pre(ng >= 1 && ng <= CP_GMAX)
fn ct_cp_jrun(ctr: u64, src: u64, dst: u64, ng: u64) -> u64 {
    let c = bufaddr(cp_jctl);
    let i = 0;
    while i < 8 fuel 8 {
        store64(c + 8 * i, cp_in[2 * i] | (cp_in[2 * i + 1] << 32));
        i = i + 1;
    }
    store64(c + 48, (ctr & CP_M32) | (cp_in[13] << 32));
    store64(c + 64, src);
    store64(c + 72, dst);
    ct_cc_jcall(c, ng);
    return 0;
}

// n16 >= 1 groups of sixteen blocks from block counter ctr (state in cp_in):
// dst[0..1024 n16] = src[0..1024 n16] ^ keystream.
// ct-public: ctr src dst n16
@pre(n16 >= 1 && n16 <= CP_HMAX)
fn ct_cp_jrun16(ctr: u64, src: u64, dst: u64, n16: u64) -> u64 {
    let c = bufaddr(cp_jctl);
    let i = 0;
    while i < 8 fuel 8 {
        store64(c + 8 * i, cp_in[2 * i] | (cp_in[2 * i + 1] << 32));
        i = i + 1;
    }
    store64(c + 48, (ctr & CP_M32) | (cp_in[13] << 32));
    store64(c + 64, src);
    store64(c + 72, dst);
    ct_cc16_jcall(c, n16);
    return 0;
}

// dst[0..k] = src[0..k] ^ ks[0..k], eight bytes at a time.
// ct-entry (not ct_: its loop bounds test the public length twice)
// ct-public: src ks dst k
@span(src, k, ks, k, dst, k)
fn cp_jxor(src: u64, ks: u64, dst: u64, k: u64) -> u64 {
    let i = 0;
    while i < k && i + 8 <= k fuel 17592186044416 {
        store64(dst + i, load64(src + i) ^ load64(ks + i));
        i = i + 8;
    }
    let t = 0;
    while t < 8 && i < k fuel 8 {
        store8(dst + i, load8(src + i) ^ load8(ks + i));
        i = i + 1;
        t = t + 1;
    }
    return 0;
}

// dst[p..n] = src[p..n] ^ cp_jks[0..n - p] for n - p < 256 (cp_jstream's
// last partial group), eight bytes at a time.
// ct-entry (not ct_: its loop bounds test the public length twice)
// ct-public: src dst n p
@span(src, n, dst, n)
fn cp_jtail(src: u64, dst: u64, n: u64, p: u64) -> u64 {
    let ks = bufaddr(cp_jks);
    let i = p;
    let j = 0;
    while j < 248 && i < n && i + 8 <= n fuel 31 {
        store64(dst + i, load64(src + i) ^ load64(ks + j));
        i = i + 8;
        j = j + 8;
    }
    let t = 0;
    while t < 8 && j < 256 && i < n fuel 8 {
        store8(dst + i, load8(src + i) ^ cp_jks[j]);
        i = i + 1;
        j = j + 1;
        t = t + 1;
    }
    return 0;
}

// cp_stream on the generated code: from 1 KiB, whole 1 KiB groups
// (sixteen blocks) in place on the 16-block kernel and the rest on
// cp_jrest; shorter, or without the 16-block kernel (cp_jit_cc16 0), all of
// it on cp_jstream4.
// ct-entry
// ct-public: ctr src n dst
@span(src, n, dst, n) @pre(n <= CP_NMAX)
fn cp_jstream(ctr: u64, src: u64, n: u64, dst: u64) -> u64 {
    if cp_jit_cc16 == 0 || n < 1024 {
        return cp_jstream4(ctr, src, n, dst);
    }
    let h = n / 1024;
    if h > 0 {
        ct_cp_jrun16(ctr, src, dst, h);
    }
    let r = n % 1024;
    if r > 0 {
        cp_jrest((ctr & CP_M32) + 16 * h, src, n, dst, r);
    }
    return 0;
}

// cp_jstream's last r bytes (r < 1 KiB, from block counter ctr): whole
// 256-byte groups in place, the rest against one group of keystream in
// cp_jks (cp_jstream4 on dst[n - r..n] = src[n - r..n] ^ keystream).
// ct-entry
// ct-public: ctr src n dst r
@span(src, n, dst, n) @pre(r < 1024)
fn cp_jrest(ctr: u64, src: u64, n: u64, dst: u64, r: u64) -> u64 {
    // always taken (r = n % 1024); the test gives the checker r <= n
    if r > n {
        return 0;
    }
    let p = n - r;
    let g = r / 256;
    if g > 0 {
        ct_cp_jrun(ctr, src + p, dst + p, g);
    }
    let q = p + 256 * g;
    if q < n {
        ct_cp_jrun((ctr & CP_M32) + 4 * g, bufaddr(cp_jz), bufaddr(cp_jks), 1);
        cp_jtail(src, dst, n, q);
    }
    return 0;
}

// cp_jstream's whole 256-byte groups in place, the rest against one group
// of keystream in cp_jks.
// ct-entry
// ct-public: ctr src n dst
@span(src, n, dst, n) @pre(n <= CP_NMAX)
fn cp_jstream4(ctr: u64, src: u64, n: u64, dst: u64) -> u64 {
    let g = n / 256;
    if g > 0 {
        ct_cp_jrun(ctr, src, dst, g);
    }
    let p = g * 256;
    if p < n {
        ct_cp_jrun((ctr & CP_M32) + 4 * g, bufaddr(cp_jz), bufaddr(cp_jks), 1);
        cp_jtail(src, dst, n, p);
    }
    return 0;
}

// Blocks 0..3 into cp_jks and the one-time key (block 0) into cp_otk.
fn ct_cp_jhead() -> u64 {
    ct_cp_jrun(0, bufaddr(cp_jz), bufaddr(cp_jks), 1);
    let i = 0;
    while i < 32 fuel 32 {
        cp_otk[i] = cp_jks[i];
        i = i + 1;
    }
    return 0;
}

// The AEAD's stream from block 1 after ct_cp_jhead: blocks 1..3 from
// cp_jks, the rest from block 4 on.
// ct-entry
// ct-public: src n dst
@span(src, n, dst, n) @pre(n <= CP_NMAX)
fn cp_jbody(src: u64, n: u64, dst: u64) -> u64 {
    if n > 192 {
        cp_jxor(src, bufaddr(cp_jks) + 64, dst, 192);
        cp_jstream(4, src + 192, n - 192, dst + 192);
    } else {
        cp_jxor(src, bufaddr(cp_jks) + 64, dst, n);
    }
    return 0;
}

@span(key, 32, nonce, 12, src, n, dst, n) @pre(n <= CP_NMAX)
fn cp_chacha20(key: u64, nonce: u64, ctr: u64, src: u64, n: u64, dst: u64) -> u64 {
    ct_cp_setup(key, nonce, ctr);
    return cp_stream(ctr, src, n, dst);
}

// ct-public: dst
@span(dst, 64)
fn ct_cp_ksout(dst: u64) -> u64 {
    let i = 0;
    while i < 64 fuel 64 {
        store8(dst + i, cp_ks[i]);
        i = i + 1;
    }
    return 0;
}

@span(key, 32, nonce, 12, dst, 64)
fn cp_block(key: u64, nonce: u64, ctr: u64, dst: u64) -> u64 {
    ct_cp_setup(key, nonce, ctr);
    ct_cp_core();
    return ct_cp_ksout(dst);
}

// Little-endian 32-bit word at a.
// ct-public: a
@span(a, 4)
fn ct_cp_le32(a: u64) -> u64 {
    return load8(a) | (load8(a + 1) << 8) | (load8(a + 2) << 16) | (load8(a + 3) << 24);
}

// Poly1305 key (r clamped into 26-bit limbs, s) from the 32 bytes at key.
// ct-public: key
@span(key, 32)
fn ct_cp_poly_init(key: u64) -> u64 {
    let t0 = ct_cp_le32(key);
    let t1 = ct_cp_le32(key + 4);
    let t2 = ct_cp_le32(key + 8);
    let t3 = ct_cp_le32(key + 12);
    cp_r[0] = t0 & 0x3ffffff;
    cp_r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
    cp_r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
    cp_r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
    cp_r[4] = (t3 >> 8) & 0x00fffff;
    let i = 0;
    while i < 5 fuel 5 {
        cp_h[i] = 0;
        i = i + 1;
    }
    let j = 0;
    while j < 4 fuel 4 {
        cp_pads[j] = ct_cp_le32(key + 16 + 4 * j);
        j = j + 1;
    }
    return 0;
}

// cp_pb[0..17] = 0, then the k <= 16 bytes at a.
// ct-entry (not ct_: its loop bounds test the public length twice)
// ct-public: a k
@span(a, k)
fn cp_pb_load(a: u64, k: u64) -> u64 {
    let i = 0;
    while i < 17 fuel 17 {
        cp_pb[i] = 0;
        i = i + 1;
    }
    let j = 0;
    while j < k && j < 16 fuel 16 {
        cp_pb[j] = load8(a + j);
        j = j + 1;
    }
    return 0;
}

// h = (h + block) * r mod 2^130 - 5 for the 16 bytes in cp_pb; hibit is 1
// for a full block (2^128 added), 0 for a padded final one.
// ct-public: hibit
@pre(hibit <= 1)
fn ct_cp_poly_block(hibit: u64) -> u64 {
    let t0 = cp_pb[0] | (cp_pb[1] << 8) | (cp_pb[2] << 16) | (cp_pb[3] << 24);
    let t1 = cp_pb[4] | (cp_pb[5] << 8) | (cp_pb[6] << 16) | (cp_pb[7] << 24);
    let t2 = cp_pb[8] | (cp_pb[9] << 8) | (cp_pb[10] << 16) | (cp_pb[11] << 24);
    let t3 = cp_pb[12] | (cp_pb[13] << 8) | (cp_pb[14] << 16) | (cp_pb[15] << 24);
    let h0 = cp_h[0] + (t0 & CP_M26);
    let h1 = cp_h[1] + (((t0 >> 26) | (t1 << 6)) & CP_M26);
    let h2 = cp_h[2] + (((t1 >> 20) | (t2 << 12)) & CP_M26);
    let h3 = cp_h[3] + (((t2 >> 14) | (t3 << 18)) & CP_M26);
    let h4 = cp_h[4] + ((t3 >> 8) | (hibit << 24));
    let r0 = cp_r[0];
    let r1 = cp_r[1];
    let r2 = cp_r[2];
    let r3 = cp_r[3];
    let r4 = cp_r[4];
    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;
    let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
    let c = d0 >> 26;
    h0 = d0 & CP_M26;
    d1 = d1 + c;
    c = d1 >> 26;
    h1 = d1 & CP_M26;
    d2 = d2 + c;
    c = d2 >> 26;
    h2 = d2 & CP_M26;
    d3 = d3 + c;
    c = d3 >> 26;
    h3 = d3 & CP_M26;
    d4 = d4 + c;
    c = d4 >> 26;
    h4 = d4 & CP_M26;
    h0 = h0 + c * 5;
    c = h0 >> 26;
    h0 = h0 & CP_M26;
    h1 = h1 + c;
    cp_h[0] = h0;
    cp_h[1] = h1;
    cp_h[2] = h2;
    cp_h[3] = h3;
    cp_h[4] = h4;
    return 0;
}

// Feed n bytes at a: full blocks, then (pad = 1) an RFC 8439 2.5 final
// partial block with its 0x01 byte, or (pad = 0) a zero-padded full block
// as the AEAD's pad16 needs.
// ct-entry
// ct-public: a n pad
@span(a, n) @pre(n <= CP_NMAX)
fn cp_poly_feed(a: u64, n: u64, pad: u64) -> u64 {
    let p = 0;
    while p < n fuel 8796093022208 {
        if n - p < 16 {
            cp_pb_load(a + p, n - p);
            if pad == 1 {
                // n - p < 16: the mask is the identity
                cp_pb[(n - p) & 15] = 1;
                ct_cp_poly_block(0);
            } else {
                ct_cp_poly_block(1);
            }
        } else {
            cp_pb_load(a + p, 16);
            ct_cp_poly_block(1);
        }
        p = p + 16;
    }
    return 0;
}

// Tag = (h mod 2^130 - 5) + s mod 2^128 into cp_tag.
fn ct_cp_poly_finish() -> u64 {
    let h0 = cp_h[0];
    let h1 = cp_h[1];
    let h2 = cp_h[2];
    let h3 = cp_h[3];
    let h4 = cp_h[4];
    let c = h1 >> 26;
    h1 = h1 & CP_M26;
    h2 = h2 + c;
    c = h2 >> 26;
    h2 = h2 & CP_M26;
    h3 = h3 + c;
    c = h3 >> 26;
    h3 = h3 & CP_M26;
    h4 = h4 + c;
    c = h4 >> 26;
    h4 = h4 & CP_M26;
    h0 = h0 + c * 5;
    c = h0 >> 26;
    h0 = h0 & CP_M26;
    h1 = h1 + c;
    // g = h + 5 - 2^130; take g when it is non-negative (h >= p).
    let g0 = h0 + 5;
    c = g0 >> 26;
    g0 = g0 & CP_M26;
    let g1 = h1 + c;
    c = g1 >> 26;
    g1 = g1 & CP_M26;
    let g2 = h2 + c;
    c = g2 >> 26;
    g2 = g2 & CP_M26;
    let g3 = h3 + c;
    c = g3 >> 26;
    g3 = g3 & CP_M26;
    let g4 = wsub(h4 + c, 67108864);
    let neg = g4 >> 63;
    let mg = wsub(neg, 1);
    let mh = wsub(0, neg);
    h0 = (h0 & mh) | (g0 & mg);
    h1 = (h1 & mh) | (g1 & mg);
    h2 = (h2 & mh) | (g2 & mg);
    h3 = (h3 & mh) | (g3 & mg);
    h4 = (h4 & mh) | (g4 & CP_M26 & mg);
    let w0 = (h0 | (h1 << 26)) & CP_M32;
    let w1 = ((h1 >> 6) | (h2 << 20)) & CP_M32;
    let w2 = ((h2 >> 12) | (h3 << 14)) & CP_M32;
    let w3 = ((h3 >> 18) | (h4 << 8)) & CP_M32;
    let f = w0 + cp_pads[0];
    w0 = f & CP_M32;
    f = w1 + cp_pads[1] + (f >> 32);
    w1 = f & CP_M32;
    f = w2 + cp_pads[2] + (f >> 32);
    w2 = f & CP_M32;
    f = w3 + cp_pads[3] + (f >> 32);
    w3 = f & CP_M32;
    let k = 0;
    while k < 4 fuel 4 {
        cp_tag[k] = (w0 >> (8 * k)) & 255;
        cp_tag[4 + k] = (w1 >> (8 * k)) & 255;
        cp_tag[8 + k] = (w2 >> (8 * k)) & 255;
        cp_tag[12 + k] = (w3 >> (8 * k)) & 255;
        k = k + 1;
    }
    return 0;
}

// ct-public: dst
@span(dst, 16)
fn ct_cp_tagout(dst: u64) -> u64 {
    let i = 0;
    while i < 16 fuel 16 {
        store8(dst + i, cp_tag[i]);
        i = i + 1;
    }
    return 0;
}

@span(key, 32, msg, n, dst, 16) @pre(n <= CP_NMAX)
fn cp_poly1305(key: u64, msg: u64, n: u64, dst: u64) -> u64 {
    ct_cp_poly_init(key);
    cp_poly_feed(msg, n, 1);
    ct_cp_poly_finish();
    return ct_cp_tagout(dst);
}

// The one-time Poly1305 key: block 0's first 32 bytes, into cp_otk.
fn ct_cp_otk() -> u64 {
    cp_in[12] = 0;
    ct_cp_core();
    let i = 0;
    while i < 32 fuel 32 {
        cp_otk[i] = cp_ks[i];
        i = i + 1;
    }
    return 0;
}

// The AEAD tag over aad and ciphertext ct (n bytes) into cp_tag.
// ct-entry
// ct-public: aad aad_n ct n
@span(aad, aad_n, ct, n) @pre(aad_n <= CP_NMAX && n <= CP_NMAX)
fn cp_aead_tag(aad: u64, aad_n: u64, ct: u64, n: u64) -> u64 {
    if cp_jit_py != 0 {
        return cp_jtag(aad, aad_n, ct, n);
    }
    ct_cp_poly_init(bufaddr(cp_otk));
    cp_poly_feed(aad, aad_n, 0);
    cp_poly_feed(ct, n, 0);
    let k = 0;
    while k < 8 fuel 8 {
        cp_pb[k] = (aad_n >> (8 * k)) & 255;
        cp_pb[8 + k] = (n >> (8 * k)) & 255;
        k = k + 1;
    }
    ct_cp_poly_block(1);
    return ct_cp_poly_finish();
}

// n bytes at a into the generated Poly1305 (cp_jpc), the last partial
// block zero-padded: a run of at least CP_PZMIN full blocks on the IFMA
// kernel eight at a time and its last nb % 8 on the scalar one, a shorter
// run (or every run without IFMA) on the scalar one.
// ct-entry
// ct-public: a n
@span(a, n) @pre(n <= CP_NMAX)
fn cp_jfeed(a: u64, n: u64) -> u64 {
    let c = bufaddr(cp_jpc);
    let nb = n / 16;
    if cp_jit_pz != 0 && nb >= CP_PZMIN {
        let g = nb / 8;
        store64(c + 48, a);
        ct_pz_jcall(bufaddr(cp_jpc), g);
        let q = nb % 8;
        if q > 0 {
            store64(c + 48, a + 128 * g);
            ct_py_jcall(bufaddr(cp_jpc), q);
        }
    } else if nb > 0 {
        store64(c + 48, a);
        ct_py_jcall(bufaddr(cp_jpc), nb);
    }
    let p = 16 * nb;
    if p < n {
        let pb = bufaddr(cp_jpb);
        store64(pb, 0);
        store64(pb + 8, 0);
        let i = p;
        let j = 0;
        while j < 16 && i < n fuel 16 {
            cp_jpb[j] = load8(a + i);
            i = i + 1;
            j = j + 1;
        }
        store64(c + 48, pb);
        ct_py_jcall(bufaddr(cp_jpc), 1);
    }
    return 0;
}

// cp_aead_tag on the generated Poly1305 (radix 2^64), finished by
// ct_cp_poly_finish from the same value in 26-bit limbs.
// ct-entry
// ct-public: aad aad_n ct n
@span(aad, aad_n, ct, n) @pre(aad_n <= CP_NMAX && n <= CP_NMAX)
fn cp_jtag(aad: u64, aad_n: u64, ct: u64, n: u64) -> u64 {
    let k = bufaddr(cp_otk);
    ct_cp_poly_init(k);
    let c = bufaddr(cp_jpc);
    store64(c, 0);
    store64(c + 8, 0);
    store64(c + 16, 0);
    let r0 = load64(k) & 0x0ffffffc0fffffff;
    let r1 = load64(k + 8) & 0x0ffffffc0ffffffc;
    store64(c + 24, r0);
    store64(c + 32, r1);
    store64(c + 40, r1 + (r1 >> 2));
    cp_jfeed(aad, aad_n);
    cp_jfeed(ct, n);
    let pb = bufaddr(cp_jpb);
    store64(pb, aad_n);
    store64(pb + 8, n);
    store64(c + 48, pb);
    ct_py_jcall(bufaddr(cp_jpc), 1);
    let h0 = load64(c);
    let h1 = load64(c + 8);
    let h2 = load64(c + 16);
    cp_h[0] = h0 & CP_M26;
    cp_h[1] = (h0 >> 26) & CP_M26;
    cp_h[2] = ((h0 >> 52) | (h1 << 12)) & CP_M26;
    cp_h[3] = (h1 >> 14) & CP_M26;
    // h2 <= 4 after the generated code's partial reduction: the mask is
    // the identity and keeps cp_h[4] below 2^27
    cp_h[4] = (h1 >> 40) | ((h2 & 7) << 24);
    return ct_cp_poly_finish();
}

// ct-entry
// ct-public: key nonce aad aad_n pt n out tag
@span(key, 32, nonce, 12, aad, aad_n, pt, n, out, n, tag, 16) @pre(aad_n <= CP_NMAX && n <= CP_NMAX)
// Budget: today's static bound, ratchets down (a CP_NMAX record on the tl0 rounds, the CPU-without-AVX-512 path; the generated path is ~130M).
// ct-public-out: out tag
// ct-secret: key
@insns(3780418846)
fn cp_seal(key: u64, nonce: u64, aad: u64, aad_n: u64, pt: u64, n: u64, out: u64, tag: u64) -> u64 {
    ct_cp_setup(key, nonce, 0);
    if cp_jit_cc != 0 {
        ct_cp_jhead();
        cp_jbody(pt, n, out);
    } else {
        ct_cp_otk();
        cp_stream(1, pt, n, out);
    }
    cp_aead_tag(aad, aad_n, out, n);
    ct_cp_tagout(tag);
    return n + 16;
}

// 1 when the 16 bytes at a equal cp_tag, else 0, in constant time.
// ct-public: a
@span(a, 16)
fn ct_cp_tag_eq(a: u64) -> u64 {
    let acc = 0;
    let i = 0;
    while i < 16 fuel 16 {
        acc = acc | (load8(a + i) ^ cp_tag[i]);
        i = i + 1;
    }
    return wsub(acc, 1) >> 63;
}

// ct-public: dst n
@span(dst, n) @pre(n <= CP_NMAX)
fn ct_cp_zero(dst: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 140737488355328 {
        store8(dst + i, 0);
        i = i + 1;
    }
    return 0;
}

// ct-entry
// ct-public: key nonce aad aad_n ct m tag out
@span(key, 32, nonce, 12, aad, aad_n, ct, m, tag, 16, out, m) @pre(aad_n <= CP_NMAX && m <= CP_NMAX)
// Budget: today's static bound, ratchets down (as cp_seal).
// ct-secret: key
@insns(3802056619)
fn cp_open(key: u64, nonce: u64, aad: u64, aad_n: u64, ct: u64, m: u64, tag: u64, out: u64) -> u64 {
    ct_cp_setup(key, nonce, 0);
    if cp_jit_cc != 0 {
        ct_cp_jhead();
    } else {
        ct_cp_otk();
    }
    cp_aead_tag(aad, aad_n, ct, m);
    // ct-declassify: the tag check's verdict is the result
    let ok = ct_cp_tag_eq(tag);
    if ok != 1 {
        ct_cp_zero(out, m);
        return CP_FAIL;
    }
    if cp_jit_cc != 0 {
        cp_jbody(ct, m, out);
    } else {
        cp_stream(1, ct, m, out);
    }
    return m;
}
