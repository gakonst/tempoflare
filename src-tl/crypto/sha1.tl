// SHA-1 (FIPS 180-4) in tl0, for the WebSocket handshake's
// Sec-WebSocket-Accept (node/rpc_ws.tl, RFC 6455 4.2.2). Public data only:
// not for anything that needs collision resistance.
//
// Build: crypto/sha1.tl YOURS.tl (needs nothing else).
// API: sha1_to(src, n, dst) hashes the n bytes at arena address src and
// stores the 20 digest bytes at dst; returns 0. Messages up to SHA1_CAP
// bytes. Words are u64 holding 32-bit values.

const SHA1_CAP = 1048576;
var sha1_h: [u64; 5];
var sha1_w: [u64; 80];
var sha1_blk: [u8; 128];      // one message block, or the two padded last ones

@pre(n >= 1 && n <= 31)
fn sha1_rol(x: u64, n: u64) -> u64 {
    return ((x << n) | (x >> (32 - n))) & 4294967295;
}

// The block at sha1_blk[o..o + 64].
@pre(o <= 64)
fn sha1_block(o: u64) -> u64 {
    let t = 0;
    while t < 16 fuel 16 {
        let q = o + 4 * t;
        sha1_w[t] = (sha1_blk[q] << 24) | (sha1_blk[q + 1] << 16) | (sha1_blk[q + 2] << 8) | sha1_blk[q + 3];
        t = t + 1;
    }
    while t < 80 fuel 64 {
        sha1_w[t] = sha1_rol(sha1_w[t - 3] ^ sha1_w[t - 8] ^ sha1_w[t - 14] ^ sha1_w[t - 16], 1);
        t = t + 1;
    }
    let a = sha1_h[0];
    let b = sha1_h[1];
    let c = sha1_h[2];
    let d = sha1_h[3];
    let e = sha1_h[4];
    t = 0;
    while t < 80 fuel 80 {
        let f = 0;
        let k = 0;
        if t < 20 {
            f = (b & c) | ((b ^ 4294967295) & d);
            k = 1518500249;
        } else if t < 40 {
            f = b ^ c ^ d;
            k = 1859775393;
        } else if t < 60 {
            f = (b & c) | (b & d) | (c & d);
            k = 2400959708;
        } else {
            f = b ^ c ^ d;
            k = 3395469782;
        }
        let tmp = (sha1_rol(a, 5) + f + e + k + sha1_w[t]) & 4294967295;
        e = d;
        d = c;
        c = sha1_rol(b, 30);
        b = a;
        a = tmp;
        t = t + 1;
    }
    sha1_h[0] = (sha1_h[0] + a) & 4294967295;
    sha1_h[1] = (sha1_h[1] + b) & 4294967295;
    sha1_h[2] = (sha1_h[2] + c) & 4294967295;
    sha1_h[3] = (sha1_h[3] + d) & 4294967295;
    sha1_h[4] = (sha1_h[4] + e) & 4294967295;
    return 0;
}

// The message through sha1_blk a block at a time, then the tail padded there:
// 0x80, zeros and the 64-bit big-endian bit length, one block when the
// tail is under 56 bytes and two otherwise.
@span(src, n, dst, 20)
@pre(n <= SHA1_CAP)
fn sha1_to(src: u64, n: u64, dst: u64) -> u64 {
    sha1_h[0] = 1732584193;
    sha1_h[1] = 4023233417;
    sha1_h[2] = 2562383102;
    sha1_h[3] = 271733878;
    sha1_h[4] = 3285377520;
    let r = 0;
    let i = 0;
    while i < n fuel SHA1_CAP {
        sha1_blk[r] = load8(src + i);
        r = (r + 1) & 63;
        if r == 0 {
            sha1_block(0);
        }
        i = i + 1;
    }
    sha1_blk[r] = 128;
    let m = 64;
    if r >= 56 {
        m = 128;
    }
    // zeros to byte 120 (past the length field of a one-block tail too)
    i = r + 1;
    while i < 120 fuel 120 {
        sha1_blk[i] = 0;
        i = i + 1;
    }
    let bits = n * 8;
    let j = 0;
    while j < 8 fuel 8 {
        sha1_blk[m - 8 + j] = (bits >> (56 - 8 * j)) & 255;
        j = j + 1;
    }
    sha1_block(0);
    if m == 128 {
        sha1_block(64);
    }
    let k = 0;
    while k < 5 fuel 5 {
        store8(dst + 4 * k, (sha1_h[k] >> 24) & 255);
        store8(dst + 4 * k + 1, (sha1_h[k] >> 16) & 255);
        store8(dst + 4 * k + 2, (sha1_h[k] >> 8) & 255);
        store8(dst + 4 * k + 3, sha1_h[k] & 255);
        k = k + 1;
    }
    return 0;
}
