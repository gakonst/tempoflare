// BLAKE2b's compression function F (RFC 7693 section 3.2) as EIP-152
// specifies it for the EVM's 0x09 precompile, in tl0: any number of rounds
// (round i uses sigma[i mod 10]), caller-supplied state, message, offset
// counter and final flag. Ported from the EVM lane's src-tl/exec/
// precompile.tl into crypto ownership. Public data, not constant time.
//
// Build: crypto/blake2f.tl YOURS.tl (needs nothing else).
// API:
//   blake2f(rounds, h, m, t, f)      F on arena bytes: h = 64 bytes (8 LE
//                                    u64, updated in place), m = 128 bytes
//                                    (16 LE u64), t = 16 bytes (t0, t1 LE),
//                                    f = 0 or 1 (final block); returns 0
//   blake2f_precompile(in, n, out)   EIP-152: n must be 213 and the final
//                                    byte in[212] 0 or 1, else returns 0
//                                    and writes nothing; otherwise writes
//                                    the 64-byte h at out and returns 64.
//                                    rounds = BE u32 at in[0..4]; the gas
//                                    (= rounds) is the caller's business
//   b2f_rounds(r)                    r rounds on b2f_v (16 u64) with the
//                                    message b2f_m (16 u64), in place
//   b2f_jit                          0, or the address of generated code
//                                    f(st, nblocks) running nblocks times
//                                    the 10 rounds over st = v[0..16] ||
//                                    m[0..16] (u64 words) || count (st +
//                                    256), as crypto/x86_jit.tl's
//                                    xj_blake2b_build() makes; when set,
//                                    blake2f runs whole 10-round blocks
//                                    there (rt.tl's rt_call2) and the rest
//                                    here.

var b2f_v: [u64; 16];
var b2f_m: [u64; 16];
var b2f_jit: u64;
// the generated code's state: v (words 0..16), m (16..32), count (32)
var b2f_st: [u64; 64];
// blake2f_precompile's private copies of h, m and t
var b2f_hc: [u64; 8];
var b2f_mc: [u64; 16];
var b2f_tc: [u64; 2];
// sigma, one hex digit each, 10 rows of 16
var b2f_sigma: [u8; 161] = "0123456789abcdefea489fd61c02b753b8c052fdae3671947931dcbe265a40f8905724afe1bc683d2c6a0b834d75fe19c51fed4a0763928bdb7ec13950f4862a6fe9b308c2d714a5a2847615fb9e3cd0";
@range(15) var b2f_sg: [u64; 160];
var b2f_ready: u64;

@total fn b2f_iv(i: u64) -> u64 {
    if i == 0 {
        return 0x6a09e667f3bcc908;
    }
    if i == 1 {
        return 0xbb67ae8584caa73b;
    }
    if i == 2 {
        return 0x3c6ef372fe94f82b;
    }
    if i == 3 {
        return 0xa54ff53a5f1d36f1;
    }
    if i == 4 {
        return 0x510e527fade682d1;
    }
    if i == 5 {
        return 0x9b05688c2b3e6c1f;
    }
    if i == 6 {
        return 0x1f83d9abfb41bd6b;
    }
    return 0x5be0cd19137e2179;
}

@once fn b2f_init() -> u64 {
    if b2f_ready == 1 {
        return 0;
    }
    let i = 0;
    while i < 160 fuel 160 {
        // hex digit: bit 6 is set only for letters, and 'a' + 9 = 0x6a
        let c = b2f_sigma[i];
        b2f_sg[i] = (c + 9 * ((c >> 6) & 1)) & 15;
        i = i + 1;
    }
    b2f_ready = 1;
    return 0;
}

fn b2f_g(a: u64, b: u64, c: u64, d: u64, x: u64, y: u64) -> u64 {
    let va = wadd(wadd(b2f_v[a], b2f_v[b]), x);
    let vd = rotr(b2f_v[d] ^ va, 32);
    let vc = wadd(b2f_v[c], vd);
    let vb = rotr(b2f_v[b] ^ vc, 24);
    va = wadd(wadd(va, vb), y);
    vd = rotr(vd ^ va, 16);
    vc = wadd(vc, vd);
    b2f_v[b] = rotr(vb ^ vc, 63);
    b2f_v[a] = va;
    b2f_v[c] = vc;
    b2f_v[d] = vd;
    return 0;
}

// The compression loop, kept as it was (machine code unchanged): s steps by
// 16 and wraps at 160 (tl0c's wrap caps keep it a multiple of 16 at most 144
// at the head), so s + 15 < 160 indexes b2f_sg, whose entries are hex
// digits (@range(15)) indexing b2f_m; r < 2^32 (a BE u32) bounds the fuel.
@total @pre(r < 4294967296)
fn b2f_rounds(r: u64) -> u64 {
    b2f_init();
    let i = 0;
    let s = 0;
    while i < r fuel 4294967296 {
        b2f_g(0, 4, 8, 12, b2f_m[b2f_sg[s]], b2f_m[b2f_sg[s + 1]]);
        b2f_g(1, 5, 9, 13, b2f_m[b2f_sg[s + 2]], b2f_m[b2f_sg[s + 3]]);
        b2f_g(2, 6, 10, 14, b2f_m[b2f_sg[s + 4]], b2f_m[b2f_sg[s + 5]]);
        b2f_g(3, 7, 11, 15, b2f_m[b2f_sg[s + 6]], b2f_m[b2f_sg[s + 7]]);
        b2f_g(0, 5, 10, 15, b2f_m[b2f_sg[s + 8]], b2f_m[b2f_sg[s + 9]]);
        b2f_g(1, 6, 11, 12, b2f_m[b2f_sg[s + 10]], b2f_m[b2f_sg[s + 11]]);
        b2f_g(2, 7, 8, 13, b2f_m[b2f_sg[s + 12]], b2f_m[b2f_sg[s + 13]]);
        b2f_g(3, 4, 9, 14, b2f_m[b2f_sg[s + 14]], b2f_m[b2f_sg[s + 15]]);
        s = s + 16;
        if s == 160 {
            s = 0;
        }
        i = i + 1;
    }
    return 0;
}

// Runs nb 10-round blocks of the generated code b2f_jit on b2f_st (the
// call into it is rt.tl's rt_call2).
fn b2f_jit_run(nb: u64) -> u64 {
    return rt_call2(b2f_jit, b2f_st, nb);
}

@span(h, 64, m, 128, t, 16)
fn blake2f(rounds: u64, h: u64, m: u64, t: u64, f: u64) -> u64 {
    b2f_init();
    let i = 0;
    while i < 8 fuel 8 {
        b2f_v[i] = load64(h + 8 * i);
        b2f_v[i + 8] = b2f_iv(i);
        i = i + 1;
    }
    i = 0;
    while i < 16 fuel 16 {
        b2f_m[i] = load64(m + 8 * i);
        i = i + 1;
    }
    b2f_v[12] = b2f_v[12] ^ load64(t);
    b2f_v[13] = b2f_v[13] ^ load64(t + 8);
    if f == 1 {
        b2f_v[14] = b2f_v[14] ^ 18446744073709551615;
    }
    let rest = rounds;
    if b2f_jit != 0 && rounds >= 10 {
        i = 0;
        while i < 16 fuel 16 {
            b2f_st[i] = b2f_v[i];
            b2f_st[16 + i] = b2f_m[i];
            i = i + 1;
        }
        b2f_jit_run(rounds / 10);
        i = 0;
        while i < 16 fuel 16 {
            b2f_v[i] = b2f_st[i];
            i = i + 1;
        }
        rest = rounds % 10;
    }
    b2f_rounds(rest);
    i = 0;
    while i < 8 fuel 8 {
        store64(h + 8 * i, load64(h + 8 * i) ^ b2f_v[i] ^ b2f_v[i + 8]);
        i = i + 1;
    }
    return 0;
}

@span(in, n, out, 64)
fn blake2f_precompile(in: u64, n: u64, out: u64) -> u64 {
    if n != 213 {
        return 0;
    }
    let f = load8(in + 212);
    if f > 1 {
        return 0;
    }
    b2f_init();
    let rounds = (load8(in) << 24) | (load8(in + 1) << 16) | (load8(in + 2) << 8) | load8(in + 3);
    // h may overlap out or in: work on private copies
    let i = 0;
    while i < 8 fuel 8 {
        b2f_hc[i] = load64(in + 4 + 8 * i);
        i = i + 1;
    }
    i = 0;
    while i < 16 fuel 16 {
        b2f_mc[i] = load64(in + 68 + 8 * i);
        i = i + 1;
    }
    b2f_tc[0] = load64(in + 196);
    b2f_tc[1] = load64(in + 204);
    blake2f(rounds, b2f_hc, b2f_mc, b2f_tc, f);
    i = 0;
    while i < 8 fuel 8 {
        store64(out + 8 * i, b2f_hc[i]);
        i = i + 1;
    }
    return 64;
}
