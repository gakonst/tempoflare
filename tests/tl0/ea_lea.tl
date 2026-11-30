// expect: exit 0
// expect: stdout "11565445701439435439\n"
// Addresses past [base + index * 8] (gen.tl t0_am_at, t0_am_ea): raw loads
// and stores whose index is scaled by 16, 32 or 256 (shifted in a scratch
// register), loads and prefetches with an expression index 2^k * (e),
// prefetch at [base + disp], and sums as whole expressions computed by one
// lea (t0_lx_at): a scaled local, an expression term, two locals and a
// constant, a local and a constant ending a statement. The checksum is the
// one the code that formed each address in rax computed.

var buf: [u8; 16384];
var obuf: [u8; 32];
var arr: [u64; 64];

fn print(v: u64) -> u64 {
    let n = 0;
    let t = v;
    while 1 fuel 21 {
        n = n + 1;
        t = t / 10;
        if t == 0 { break; }
    }
    let i = n;
    while i > 0 fuel 21 {
        i = i - 1;
        obuf[i] = '0' + v % 10;
        v = v / 10;
    }
    obuf[n] = '\n';
    write(1, obuf, 0, n + 1);
    return 0;
}

@total @span(p, 16384) fn rd(p: u64, i: u64, x: u64) -> u64 {
    if i >= 48 {
        return 0;
    }
    let a = load64(p + 256 * i);
    let b = load64(p + i * 32 + 8);
    let c = load64(p + (i << 4) + 16);
    let d = load8(p + 128 * i + 3);
    let e = load64(p + 8 * ((x >> 3) & 1023));
    let f = load8(p + ((x >> 7) & 4095) * 2 + 1);
    let g = load64(64 + p + 16 * (x & 511));
    let h = load64(p + 32 * ((x >> 11) & 255) + 24);
    prefetch(p + 8 * i);
    prefetch(p + 32 * (x & 255));
    let z = prefetch(p + 256 * i + 64);
    return a ^ rotl(b, 1) ^ rotl(c, 2) ^ (d << 5) ^ rotl(e, 7) ^ (f << 13) ^ rotl(g, 17) ^ rotl(h, 23) ^ z;
}

@total @span(p, 16384) fn wr(p: u64, i: u64, v: u64) -> u64 {
    if i >= 48 {
        return 0;
    }
    store64(p + 256 * i + 8, v);
    store8(p + i * 64 + 1, v & 255);
    store64(p + (i << 5), wadd(v, i));
    store64(p + 16 * i + 40, rd(p, i, v) ^ v);
    store8(p + 128 * i + 2, load8(p + 32 * i));
    return 0;
}

// Sums as whole expressions: their values and the bounds they give.
@total fn sums(p: u64, i: u64, x: u64) -> u64 {
    if i >= 48 || p > 0xffffffff || x > 0xffffffff {
        return 0;
    }
    let a = p + 8 * i;
    let b = 8 * i + 40;
    let c = p + i + 7;
    let d = a + 7;
    let e = p + 8 * (x & 63) + 16;
    let f = (x & 15) * 4 + i;
    let g = p + 32 * (x & 7);
    let j = 2 * (x & 15) + 1;
    let k = wadd(arr[j], arr[f & 63]);
    arr[j] = wadd(k, a);
    let m = i + 8 * i + 3 - 2 + c;
    return a ^ rotl(b, 3) ^ rotl(c, 5) ^ rotl(d, 7) ^ rotl(e, 11) ^ rotl(f, 13) ^ rotl(g, 17) ^ rotl(j, 19) ^ k ^ rotl(m, 29);
}

// Many locals: some in registers, some in the frame.
@total @span(p, 16384) fn many(p: u64, n: u64) -> u64 {
    if n > 40 {
        return 0;
    }
    let a = 1;
    let b = 2;
    let c = 3;
    let d = 4;
    let e = 5;
    let f = 6;
    let g = 7;
    let h = 8;
    let j = 9;
    let i = 0;
    while i < n fuel 41 {
        a = wadd(a, load64(p + i * 256));
        b = b ^ load64(p + 32 * i + 16);
        c = wadd(c, load8(p + (i << 6) + 7));
        d = d ^ load64(p + 8 * (a & 2047));
        e = wadd(e, load8(p + 4 * ((b >> 5) & 4095) + 2));
        let q = p + 8 * i;
        let r = q + 24;
        f = f ^ load64(r);
        g = wadd(g, i * 16 + 5);
        h = h ^ (p + i + 9);
        prefetch(r + 8);
        j = wadd(j, a ^ b);
        store64(p + (i << 8) + 48, wadd(e, f));
        i = i + 1;
    }
    return a ^ rotl(b, 1) ^ rotl(c, 2) ^ rotl(d, 3) ^ rotl(e, 4) ^ rotl(f, 5) ^ rotl(g, 6) ^ rotl(h, 7) ^ rotl(j, 8);
}

fn main() -> u64 {
    let q = bufaddr(buf);
    let x = 0x9e3779b97f4a7c15;
    let i = 0;
    while i < 2048 fuel 2048 {
        x = wmul(x ^ (x >> 29), 0xbf58476d1ce4e5b9);
        store64(q + i * 8, x);
        i = i + 1;
    }
    let s = 0;
    i = 0;
    while i < 200 fuel 200 {
        s = wadd(rotl(s, 5), rd(q, i % 48, s));
        wr(q, (i * 7) % 47, s);
        s = s ^ sums(i * 4096, i % 48, s & 0xffffffff);
        i = i + 1;
    }
    s = s ^ many(q, 40);
    i = 0;
    while i < 2048 fuel 2048 {
        s = wadd(rotl(s, 3), load64(q + i * 8));
        i = i + 1;
    }
    print(s);
    return 0;
}
@legacy;
