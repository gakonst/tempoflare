// expect: exit 0
// expect: stdout "4383130197964688306\n"
// Raw loads and stores addressed as [base + index * 2^s + disp] (gen.tl
// t0_am_at): sums of a span's pointer, an index (times 1, 2, 4 or 8, or
// shifted by up to 3) and constants, whose + the checker proves, in
// functions where the pointer and the index sit in registers (r12 and
// r13 among them) or in the frame. The checksum is the one the code
// that formed each address in rax computed.

const K = 4096;
const OFF = 24;
var buf: [u8; 4096];
var obuf: [u8; 32];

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

@total @span(p, 4096) fn rd(p: u64, i: u64) -> u64 {
    if i >= 500 {
        return 0;
    }
    let a = load64(p + i * 8);
    let b = load64(p + 8 * i + 8);
    let c = load64(p + (i << 3) + 16);
    let d = load8(p + i + 3);
    let e = load64(OFF + p + i);
    let f = load8(p + 2 * i + 1);
    let g = load64(p + (4 * i) + 100);
    let h = load8(p + (i << 1));
    let k = load64(p);
    return a ^ rotl(b, 1) ^ rotl(c, 2) ^ (d << 5) ^ rotl(e, 7) ^ (f << 13) ^ rotl(g, 17) ^ (h << 23) ^ rotl(k, 29);
}

@total @span(p, 4096) fn wr(p: u64, i: u64, v: u64) -> u64 {
    if i >= 500 {
        return 0;
    }
    store64(p + i * 8 + 8, v);
    store8(p + i + 1, v & 255);
    store64(p + (i << 3), wadd(v, i));
    store8(p + 2 * i, (v >> 8) & 255);
    store8(p + 4 * i + 7, load8(p + i));
    store64(p + 8 * i + 24, rd(p, i) ^ v);
    store8(p + i, i & 255);
    store64(OFF + p + (i << 2), load64(p + i) ^ 0x5555);
    return 0;
}

// Many locals: some in registers, some in the frame.
@total @span(p, 4096) fn many(p: u64, n: u64) -> u64 {
    if n > 400 {
        return 0;
    }
    let s = 0;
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
    while i < n fuel 401 {
        a = wadd(a, load64(p + i * 8));
        b = b ^ load64(p + 8 * i + 16);
        c = wadd(c, load8(p + i + 7));
        d = d ^ load8(p + (i << 2) + 1);
        e = wadd(e, load64(p + 4 * i + 40));
        f = f ^ rotl(load64(p + i), 3);
        g = wadd(g, load8(p + 2 * i));
        h = h ^ load64(p + (i << 1) + 64);
        j = wadd(j, a ^ b);
        store8(p + i + 9, (a ^ c) & 255);
        store64(p + (i << 3) + 32, wadd(e, f));
        i = i + 1;
    }
    s = a ^ rotl(b, 1) ^ rotl(c, 2) ^ rotl(d, 3) ^ rotl(e, 4) ^ rotl(f, 5) ^ rotl(g, 6) ^ rotl(h, 7) ^ rotl(j, 8);
    return s;
}

// Not a leaf, and more hot locals than registers: the pointer and the
// index go to r12, r13 or the frame.
@total @span(p, 4096) fn nl(p: u64, n: u64) -> u64 {
    if n > 300 {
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
    let i = 0;
    while i < n fuel 301 {
        a = wadd(a, b ^ c ^ d ^ e ^ f ^ g ^ h);
        b = wadd(b, a ^ c ^ d ^ e ^ f ^ g ^ h);
        c = wadd(c, a ^ b ^ d ^ e ^ f ^ g ^ h);
        d = wadd(d, a ^ b ^ c ^ e ^ f ^ g ^ h);
        e = wadd(e, a ^ b ^ c ^ d ^ f ^ g ^ h);
        f = wadd(f, a ^ b ^ c ^ d ^ e ^ g ^ h);
        g = wadd(g, a ^ b ^ c ^ d ^ e ^ f ^ h);
        h = wadd(h, a ^ b ^ c ^ d ^ e ^ f ^ g);
        a = a ^ load64(p + i * 8) ^ load64(p) ^ load64(p + 16);
        b = b ^ load8(p + i) ^ load8(p + 5);
        store64(p + i * 8 + 8, a);
        store8(p + 2 * i + 1, b & 255);
        store64(p + 40, wadd(c, rd(p, i)));
        i = i + 1;
    }
    return a ^ b ^ c ^ d ^ e ^ f ^ g ^ h;
}

@total @span(p, 4096) fn few(p: u64, q: u64) -> u64 {
    let x = load64(p + 8);
    let y = load64(p);
    store64(p + 16, x ^ y);
    store8(p + 3, q & 255);
    let z = rd(p, 3);
    return wadd(z, load64(p + 24) ^ load8(p + 1) ^ load64(p + 200));
}

fn main() -> u64 {
    let q = bufaddr(buf);
    let x = 0x9e3779b97f4a7c15;
    let i = 0;
    while i < 512 fuel 512 {
        x = wmul(x ^ (x >> 29), 0xbf58476d1ce4e5b9);
        store64(q + i * 8, x);
        i = i + 1;
    }
    let s = 0;
    i = 0;
    while i < 480 fuel 480 {
        s = wadd(rotl(s, 5), rd(q, i));
        wr(q, (i * 7) % 499, s);
        i = i + 1;
    }
    s = s ^ many(q, 400);
    s = wadd(s, nl(q, 300));
    s = s ^ few(q, s);
    s = s ^ few(q + 1000, s >> 3);
    i = 0;
    while i < 512 fuel 512 {
        s = wadd(rotl(s, 3), load64(q + i * 8));
        i = i + 1;
    }
    print(s);
    return 0;
}
@legacy;
