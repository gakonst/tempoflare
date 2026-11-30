// RIPEMD-160 (Dobbertin, Bosselaers, Preneel 1996) in tl0: the EVM's 0x03
// precompile (and bitcoin-style hash160 if anything needs it). Ported from
// the EVM lane's src-tl/exec/precompile.tl into crypto ownership. Public
// data: lengths and data may drive branches (not constant time).
//
// Build: crypto/ripemd160.tl YOURS.tl (needs nothing else).
// API:
//   ripemd160_to(src, n, dst)          hash n bytes at arena address src;
//                                      stores the 20 digest bytes at dst;
//                                      returns 0 (src and dst may overlap)
//   ripemd160_precompile(in, n, out)   the 0x03 precompile's output: the
//                                      digest left-padded with 12 zero
//                                      bytes to a 32-byte word at out;
//                                      returns 32
// Full 64-byte blocks are read in place; only the final one or two padded
// blocks are copied into rmd_tail. Words are u64 holding 32-bit values.

const RMD_M32 = 4294967295;

// message word index and rotation per step, left and right lines, one hex
// digit each (indices 0..15, rotations 5..15)
var rmd_rl: [u8; 81] = "0123456789abcdef74d1a6f3c0952eb83ae49f812706db5c19ba08c4d37fe56240597c2ae138b6fd";
var rmd_rr: [u8; 81] = "5e7092b4d6f81a3c6b370d5aef8c4912f5137e69b8c2a04d86413bf05c2d97aecfa4158762de039b";
var rmd_sl: [u8; 81] = "befc5879bdef6798768db97f7cf9b7dcbd67e9dfe8d65c75bcefef989e56865c9f5b68dc5cdeb856";
var rmd_sr: [u8; 81] = "899bdff5778beec69df7c89b77c76fdb97fb866ecd5edd75f58bee6e69c9c5f885c9c5e68d65fdbb";
var rmd_h: [u64; 5];
var rmd_x: [u64; 16];
var rmd_tail: [u8; 128];

// The value of hex digit c ('0'..'9', 'a'..'f'): bit 6 is set only for
// letters, and 'a' + 9 = 0x6a.
fn rmd_hexd(c: u64) -> u64 {
    return (c + 9 * ((c >> 6) & 1)) & 15;
}

@pre(s <= 31)
fn rmd_rol(x: u64, s: u64) -> u64 {
    return ((x << s) | (x >> (32 - s))) & RMD_M32;
}

// The round function of group g (0..4) on 32-bit x, y, z.
@total fn rmd_fg(g: u64, x: u64, y: u64, z: u64) -> u64 {
    if g == 0 {
        return x ^ y ^ z;
    }
    if g == 1 {
        return (x & y) | ((x ^ RMD_M32) & z);
    }
    if g == 2 {
        return (x | (y ^ RMD_M32)) ^ z;
    }
    if g == 3 {
        return (x & z) | (y & (z ^ RMD_M32));
    }
    return x ^ (y | (z ^ RMD_M32));
}

@total fn rmd_kleft(g: u64) -> u64 {
    if g == 0 {
        return 0;
    }
    if g == 1 {
        return 0x5a827999;
    }
    if g == 2 {
        return 0x6ed9eba1;
    }
    if g == 3 {
        return 0x8f1bbcdc;
    }
    return 0xa953fd4e;
}

@total fn rmd_kright(g: u64) -> u64 {
    if g == 0 {
        return 0x50a28be6;
    }
    if g == 1 {
        return 0x5c4dd124;
    }
    if g == 2 {
        return 0x6d703ef3;
    }
    if g == 3 {
        return 0x7a6d76e9;
    }
    return 0;
}

// rmd_h = compress(rmd_h, the 64-byte block at src + o); halts (exit 70)
// unless it lies inside the n bytes at src.
@span(src, n)
fn rmd_compress(src: u64, n: u64, o: u64) -> u64 {
    if o + 64 > n {
        rt_fatal(70);
    }
    let b = src + o;
    let i = 0;
    while i < 8 fuel 8 {
        let w = load64(b + 8 * i);
        rmd_x[2 * i] = w & RMD_M32;
        rmd_x[2 * i + 1] = w >> 32;
        i = i + 1;
    }
    let al = rmd_h[0];
    let bl = rmd_h[1];
    let cl = rmd_h[2];
    let dl = rmd_h[3];
    let el = rmd_h[4];
    let ar = al;
    let br = bl;
    let cr = cl;
    let dr = dl;
    let er = el;
    let g = 0;
    while g < 5 fuel 5 {
        let kl = rmd_kleft(g);
        let kr = rmd_kright(g);
        let jj = 0;
        while jj < 16 fuel 16 {
            let j = 16 * g + jj;
            let t = wadd(rmd_rol(wadd(wadd(al, rmd_fg(g, bl, cl, dl)), wadd(rmd_x[rmd_hexd(rmd_rl[j])], kl)) & RMD_M32, rmd_hexd(rmd_sl[j])), el) & RMD_M32;
            al = el;
            el = dl;
            dl = rmd_rol(cl, 10);
            cl = bl;
            bl = t;
            t = wadd(rmd_rol(wadd(wadd(ar, rmd_fg(4 - g, br, cr, dr)), wadd(rmd_x[rmd_hexd(rmd_rr[j])], kr)) & RMD_M32, rmd_hexd(rmd_sr[j])), er) & RMD_M32;
            ar = er;
            er = dr;
            dr = rmd_rol(cr, 10);
            cr = br;
            br = t;
            jj = jj + 1;
        }
        g = g + 1;
    }
    let t = wadd(wadd(rmd_h[1], cl), dr) & RMD_M32;
    rmd_h[1] = wadd(wadd(rmd_h[2], dl), er) & RMD_M32;
    rmd_h[2] = wadd(wadd(rmd_h[3], el), ar) & RMD_M32;
    rmd_h[3] = wadd(wadd(rmd_h[4], al), br) & RMD_M32;
    rmd_h[4] = wadd(wadd(rmd_h[0], bl), cr) & RMD_M32;
    rmd_h[0] = t;
    return 0;
}

@span(src, n, dst, 20)
fn ripemd160_to(src: u64, n: u64, dst: u64) -> u64 {
    rmd_h[0] = 0x67452301;
    rmd_h[1] = 0xefcdab89;
    rmd_h[2] = 0x98badcfe;
    rmd_h[3] = 0x10325476;
    rmd_h[4] = 0xc3d2e1f0;
    // n < 2^47 (a span), so under 2^41 full blocks
    let nf = n / 64;
    let k = 0;
    while k < nf fuel 2199023255552 {
        rmd_compress(src, n, 64 * k);
        k = k + 1;
    }
    // tail: the rest, 0x80, zeros, then the bit length (64-bit LE) in the
    // last 8 bytes of one or two blocks
    let r = n % 64;
    let i = 0;
    let q = 64 * nf;
    while q < n fuel 140737488355328 {
        rmd_tail[i] = load8(src + q);
        i = (i + 1) & 63;
        q = q + 1;
    }
    rmd_tail[r] = 128;
    let tl = 64;
    if r >= 56 {
        tl = 128;
    }
    // zeros to byte 120 (past the length field of a one-block tail too)
    let z = r + 1;
    while z < 120 fuel 120 {
        rmd_tail[z] = 0;
        z = z + 1;
    }
    let bits = wmul(n, 8);
    k = 0;
    while k < 8 fuel 8 {
        rmd_tail[tl - 8 + k] = (bits >> (8 * k)) & 255;
        k = k + 1;
    }
    rmd_compress(rmd_tail, 128, 0);
    if tl == 128 {
        rmd_compress(rmd_tail, 128, 64);
    }
    i = 0;
    while i < 5 fuel 5 {
        let h = rmd_h[i];
        store8(dst + 4 * i, h & 255);
        store8(dst + 4 * i + 1, (h >> 8) & 255);
        store8(dst + 4 * i + 2, (h >> 16) & 255);
        store8(dst + 4 * i + 3, h >> 24);
        i = i + 1;
    }
    return 0;
}

@span(in, n, out, 32)
fn ripemd160_precompile(in: u64, n: u64, out: u64) -> u64 {
    ripemd160_to(in, n, out + 12);
    store64(out, 0);
    store8(out + 8, 0);
    store8(out + 9, 0);
    store8(out + 10, 0);
    store8(out + 11, 0);
    return 32;
}
