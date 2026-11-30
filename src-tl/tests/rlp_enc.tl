// RLP encoders, old against new: every raw writer of rlp.tl (rlp_put_u64,
// rlp_put_bytes, rlp_put_uint_be, rlp_put_hdr, rlp_wr_be) and its checked
// span writer (the same name with _s) write the same bytes and return the
// same length, on edge inputs (0, 0x7f/0x80, 55/56-byte payloads, every
// power of two and its neighbours, 2^64 - 1, empty strings, all-zero
// integers) and on random ones, each span writer given exactly the room its
// item needs. Random nested lists are built both ways and must agree and
// pass rlp_check. With an argument, a span writer given one byte too few
// must halt: rlp_bad traps, 132 (over1: an integer, over2: a string, over3: a header,
// over4: an integer at off == cap).
// Prints "rlp_enc ok cases=N"; exit 1 on the first mismatch.

const RE_REG = 8192;
const RE_CAP = 49152;

var re_x: u64;
var re_n: u64;
// 8192, twice the longest string: the reference rlp_put_uint_be passes
// src + s with n - s bytes, which the checker bounds by s and n apart.
var re_src: [u8; 8192];
var re_ta: [u8; 49152];
var re_tb: [u8; 49152];
var re_ok: [u8; 32] = "rlp_enc ok cases=";
var re_bad: [u8; 32] = "rlp_enc MISMATCH case=";

fn re_rand() -> u64 {
    re_x = wadd(wmul(re_x, 6364136223846793005), 1442695040888963407);
    return re_x >> 11;
}

// The NUL-terminated string in the n bytes at s.
@span(s, n) fn re_puts(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && i < 64 && load8(s + i) != 0 fuel 64 {
        put(load8(s + i));
        i = i + 1;
    }
    return 0;
}

fn re_fail(what: u64) -> ! {
    re_puts(bufaddr(re_bad), 32);
    put_num(re_n);
    put(32);
    put_num(what);
    put(10);
    flush();
    exit(1);
    return 0;
}

// Both buffers hold the same bytes over [0, RE_CAP), and the lengths agree.
fn re_cmp(la: u64, lb: u64, what: u64) -> u64 {
    re_n = wadd(re_n, 1);
    if la != lb {
        return re_fail(what);
    }
    let i = 0;
    while i < RE_CAP && i < 64 + la fuel 49152 {
        if re_ta[i] != re_tb[i] {
            return re_fail(what + 1000);
        }
        i = i + 1;
    }
    return 0;
}

// The first 64 + n bytes of both buffers set to the same random bytes.
fn re_fill(n: u64) -> u64 {
    let i = 0;
    while i < RE_CAP && i < 64 + n fuel 49152 {
        let b = re_rand() & 0xff;
        re_ta[i] = b;
        re_tb[i] = b;
        i = i + 1;
    }
    return 0;
}

fn re_u64(v: u64) -> u64 {
    let off = re_rand() % 32;
    re_fill(off + 16);
    let a = bufaddr(re_ta);
    let la = rlp_put_u64(a + off, v);
    let lb = rlp_put_u64_s(bufaddr(re_tb), off + la, off, v);
    return re_cmp(off + la, off + lb, 1);
}

fn re_wr(v: u64, n: u64) -> u64 {
    let off = re_rand() % 32;
    re_fill(off + 16);
    let la = rlp_wr_be(bufaddr(re_ta) + off, v, n);
    let lb = rlp_wr_be_s(bufaddr(re_tb), off + n, off, v, n);
    return re_cmp(off + la, off + lb, 2);
}

fn re_hdr(base: u64, len: u64) -> u64 {
    let off = re_rand() % 32;
    re_fill(off + 16);
    let la = rlp_put_hdr(bufaddr(re_ta) + off, base, len);
    if la != rlp_put_hdr_len(len) || la != rlp_hlen(len) {
        return re_fail(3);
    }
    let lb = rlp_put_hdr_s(bufaddr(re_tb), off + la, off, base, len);
    return re_cmp(off + la, off + lb, 4);
}

// src = re_src[0..n], z leading zero bytes then random bytes (b fixes a
// one-byte string's byte when below 256).
fn re_mk(n: u64, z: u64, b: u64) -> u64 {
    let i = 0;
    while i < n fuel 4097 {
        if i < z {
            re_src[i] = 0;
        } else {
            re_src[i] = re_rand() & 0xff;
        }
        i = i + 1;
    }
    if n == 1 && b < 256 {
        re_src[0] = b;
    }
    return 0;
}

fn re_bytes(n: u64) -> u64 {
    let off = re_rand() % 32;
    re_fill(off + n + 16);
    let s = bufaddr(re_src);
    let la = rlp_put_bytes(bufaddr(re_ta) + off, s, n);
    let lb = rlp_put_bytes_s(bufaddr(re_tb), off + la, off, s, n);
    return re_cmp(off + la, off + lb, 5);
}

fn re_uint(n: u64) -> u64 {
    let off = re_rand() % 32;
    re_fill(off + n + 16);
    let s = bufaddr(re_src);
    let la = rlp_put_uint_be(bufaddr(re_ta) + off, s, n);
    let lb = rlp_put_uint_be_s(bufaddr(re_tb), off + la, off, s, n);
    return re_cmp(off + la, off + lb, 6);
}

// A random item at region d, offset o, written the old way (mode 0, re_ta)
// or the new way (mode 1, re_tb); the same seed draws the same item.
// dep is 4 - d, the depth left (@rec): 0 exactly when d is 4.
@rec(4) fn re_item(dep: u64, mode: u64, d: u64, o: u64) -> u64 {
    let r = re_rand() % 8;
    if o > RE_CAP - RE_REG {
        return re_fail(10);
    }
    if dep == 0 || d >= 4 || r < 4 {
        let kind = re_rand() % 3;
        if kind == 0 {
            let v = re_rand() >> (re_rand() % 54);
            if re_rand() % 4 == 0 {
                v = 0;
            }
            if mode == 0 {
                return rlp_put_u64(bufaddr(re_ta) + o, v);
            }
            return rlp_put_u64_s(bufaddr(re_tb), RE_CAP, o, v);
        }
        let n = re_rand() % 61;
        if re_rand() % 3 == 0 {
            n = re_rand() % 2;
        }
        re_mk(n, re_rand() % 3, re_rand() % 300);
        if kind == 1 {
            if mode == 0 {
                return rlp_put_bytes(bufaddr(re_ta) + o, bufaddr(re_src), n);
            }
            return rlp_put_bytes_s(bufaddr(re_tb), RE_CAP, o, bufaddr(re_src), n);
        }
        if mode == 0 {
            return rlp_put_uint_be(bufaddr(re_ta) + o, bufaddr(re_src), n);
        }
        return rlp_put_uint_be_s(bufaddr(re_tb), RE_CAP, o, bufaddr(re_src), n);
    }
    let k = re_rand() % 4;
    let o2 = (d + 1) * RE_REG;
    let p = 0;
    let i = 0;
    while i < k fuel 5 {
        let q = re_item(dep - 1, mode, d + 1, o2 + p);
        if q > 1024 || p > 2048 {
            return re_fail(11);
        }
        p = p + q;
        i = i + 1;
    }
    let h = 0;
    if mode == 0 {
        h = rlp_put_hdr(bufaddr(re_ta) + o, 0xc0, p);
        rlp_copy(bufaddr(re_ta) + o + h, bufaddr(re_ta) + o2, p);
    } else {
        h = rlp_put_hdr_s(bufaddr(re_tb), RE_CAP, o, 0xc0, p);
        rlp_copy(bufaddr(re_tb) + o + h, bufaddr(re_tb) + o2, p);
    }
    return h + p;
}

fn re_tree(seed: u64) -> u64 {
    re_x = seed;
    let la = re_item(4, 0, 0, 0);
    re_x = seed;
    let lb = re_item(4, 1, 0, 0);
    re_n = wadd(re_n, 1);
    if la != lb {
        return re_fail(7);
    }
    let i = 0;
    while i < la && i < RE_CAP fuel 49152 {
        if re_ta[i] != re_tb[i] {
            return re_fail(8);
        }
        i = i + 1;
    }
    if rlp_check(bufaddr(re_ta), 0, la) != 0 {
        return re_fail(9);
    }
    return 0;
}

// A span writer given one byte too few: must halt (rlp_bad traps).
fn re_over(w: u64) -> u64 {
    let b = bufaddr(re_tb);
    if w == 1 {
        rlp_put_u64_s(b, 4 + 8, 4, 18446744073709551615);
    }
    if w == 2 {
        re_mk(56, 0, 300);
        rlp_put_bytes_s(b, 4 + 57, 4, bufaddr(re_src), 56);
    }
    if w == 3 {
        rlp_put_hdr_s(b, 4 + 3, 4, 0xc0, 65536);
    }
    if w == 4 {
        rlp_put_u64_s(b, 4, 4, 1);
    }
    return 0;
}

fn main() -> u64 {
    if argc() > 1 {
        let a = sys_argv(1);
        if sys_n == 5 {
            let c = load8(a + 4);
            if c >= 48 {
                re_over(c - 48);
            }
        }
        return 2;
    }
    re_x = 88172645463325252;
    // integers: the edges, every power of two and its neighbours, random
    re_u64(0);
    re_u64(0x7f);
    re_u64(0x80);
    re_u64(0xff);
    re_u64(18446744073709551615);
    let k = 0;
    while k < 64 fuel 65 {
        let p = 1 << k;
        re_u64(p);
        re_u64(p - 1);
        re_u64(p + 1);
        k = k + 1;
    }
    let i = 0;
    while i < 200000 fuel 200001 {
        re_u64(re_rand() >> (re_rand() % 54));
        i = i + 1;
    }
    // big-endian words of every width
    let n = 0;
    while n <= 8 fuel 10 {
        re_wr(0, n);
        re_wr(18446744073709551615, n);
        re_wr(re_rand(), n);
        n = n + 1;
    }
    // headers: every short length, the 55/56 boundary, every width of a
    // long length, 2^64 - 1, random
    let len = 0;
    while len <= 300 fuel 301 {
        re_hdr(0x80, len);
        re_hdr(0xc0, len);
        len = len + 1;
    }
    k = 0;
    while k < 64 fuel 65 {
        let p = 1 << k;
        re_hdr(0x80, p);
        re_hdr(0xc0, p - 1);
        re_hdr(0xc0, p + 1);
        k = k + 1;
    }
    re_hdr(0x80, 18446744073709551615);
    re_hdr(0xc0, 18446744073709551615);
    i = 0;
    while i < 50000 fuel 50001 {
        re_hdr(0x80 + (re_rand() % 2) * 0x40, re_rand() >> (re_rand() % 54));
        i = i + 1;
    }
    // strings: every one-byte string, every length to 300, longer ones
    let b = 0;
    while b < 256 fuel 257 {
        re_mk(1, 0, b);
        re_bytes(1);
        re_uint(1);
        b = b + 1;
    }
    n = 0;
    while n <= 300 fuel 301 {
        re_mk(n, 0, 300);
        re_bytes(n);
        re_mk(n, re_rand() % (n + 1), 300);
        re_uint(n);
        re_mk(n, n, 300);
        re_uint(n);
        re_bytes(n);
        n = n + 1;
    }
    i = 0;
    while i < 20000 fuel 20001 {
        n = re_rand() % 4096;
        if i % 2 == 0 {
            n = re_rand() % 70;
        }
        re_mk(n, re_rand() % 5, re_rand() % 300);
        re_bytes(n);
        re_uint(n);
        i = i + 1;
    }
    // nested lists
    i = 0;
    while i < 20000 fuel 20001 {
        re_tree(wadd(wmul(i, 2654435761), 12345));
        i = i + 1;
    }
    re_puts(bufaddr(re_ok), 32);
    put_num(re_n);
    put(10);
    flush();
    return 0;
}

// ---- the raw writers rlp.tl had before its callers moved to the span
// writers: the reference the _s writers are compared with ----

fn rlp_wr_be(out: u64, v: u64, n: u64) -> u64 {
    let i = 0;
    let s = n;
    while i < n && s > 0 fuel 8 {
        s = s - 1;
        store8(out + i, (v >> (8 * s)) & 0xff);
        i = i + 1;
    }
    return n;
}

// Header for a payload of len bytes; base is 0x80 (string) or 0xc0 (list).
fn rlp_put_hdr(out: u64, base: u64, len: u64) -> u64 {
    if len <= 55 {
        store8(out, base + len);
        return 1;
    }
    let ll = rlp_be_len(len);
    store8(out, base + 55 + ll);
    rlp_wr_be(out + 1, len, ll);
    return 1 + ll;
}

// The string src[0..n].
fn rlp_put_bytes(out: u64, src: u64, n: u64) -> u64 {
    if n == 1 {
        let b = load8(src);
        if b < 0x80 {
            store8(out, b);
            return 1;
        }
    }
    let h = rlp_put_hdr(out, 0x80, n);
    rlp_copy(out + h, src, n);
    return h + n;
}

// A big-endian unsigned integer src[0..n]: leading zero bytes are dropped
// (zero encodes as the empty string 0x80).
fn rlp_put_uint_be(out: u64, src: u64, n: u64) -> u64 {
    let s = 0;
    while s < n && s < 4096 fuel 4096 {
        if load8(src + s) != 0 {
            break;
        }
        s = s + 1;
    }
    let m = 0;
    if s < n {
        m = n - s;
    }
    return rlp_put_bytes(out, src + s, m);
}

fn rlp_put_u64(out: u64, v: u64) -> u64 {
    if v == 0 {
        store8(out, 0x80);
        return 1;
    }
    if v < 0x80 {
        store8(out, v);
        return 1;
    }
    let n = rlp_be_len(v);
    store8(out, 0x80 + n);
    rlp_wr_be(out + 1, v, n);
    return 1 + n;
}

