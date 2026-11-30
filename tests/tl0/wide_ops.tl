// expect: exit 0
// The wide memory forms (gen.tl t0_vop): vcopy, vzero, viszero and veq
// with n of 16 to 256 compile to ymm chunks (xmm below 32 bytes), the last
// one overlapping when 32 does not divide n. Every byte counts: veq sees a
// difference at any position, viszero a nonzero byte anywhere, vcopy is a
// memmove (all chunks read before any is written) and no form touches a
// byte outside its n. Each sized helper proves its spans (@span), so its
// call is checked against the region like load64's 8 bytes.
@span(a, 16, b, 16) fn eq16(a: u64, b: u64) -> u64 { return veq(a, b, 16); }
@span(a, 24, b, 24) fn eq24(a: u64, b: u64) -> u64 { return veq(a, b, 24); }
@span(a, 32, b, 32) fn eq32(a: u64, b: u64) -> u64 { return veq(a, b, 32); }
@span(a, 48, b, 48) fn eq48(a: u64, b: u64) -> u64 { return veq(a, b, 48); }
@span(a, 64, b, 64) fn eq64(a: u64, b: u64) -> u64 { return veq(a, b, 64); }
@span(a, 100, b, 100) fn eq100(a: u64, b: u64) -> u64 { return veq(a, b, 100); }
@span(a, 256, b, 256) fn eq256(a: u64, b: u64) -> u64 { return veq(a, b, 256); }
@span(a, 16) fn iz16(a: u64) -> u64 { return viszero(a, 16); }
@span(a, 24) fn iz24(a: u64) -> u64 { return viszero(a, 24); }
@span(a, 32) fn iz32(a: u64) -> u64 { return viszero(a, 32); }
@span(a, 48) fn iz48(a: u64) -> u64 { return viszero(a, 48); }
@span(a, 64) fn iz64(a: u64) -> u64 { return viszero(a, 64); }
@span(a, 100) fn iz100(a: u64) -> u64 { return viszero(a, 100); }
@span(a, 256) fn iz256(a: u64) -> u64 { return viszero(a, 256); }
@span(d, 16, s, 16) fn cp16(d: u64, s: u64) -> u64 { vcopy(d, s, 16); return 0; }
@span(d, 24, s, 24) fn cp24(d: u64, s: u64) -> u64 { vcopy(d, s, 24); return 0; }
@span(d, 32, s, 32) fn cp32(d: u64, s: u64) -> u64 { vcopy(d, s, 32); return 0; }
@span(d, 48, s, 48) fn cp48(d: u64, s: u64) -> u64 { vcopy(d, s, 48); return 0; }
@span(d, 64, s, 64) fn cp64(d: u64, s: u64) -> u64 { return vcopy(d, s, 64); }
@span(d, 100, s, 100) fn cp100(d: u64, s: u64) -> u64 { vcopy(d, s, 100); return 0; }
@span(d, 256, s, 256) fn cp256(d: u64, s: u64) -> u64 { vcopy(d, s, 256); return 0; }
@span(d, 16) fn z16(d: u64) -> u64 { vzero(d, 16); return 0; }
@span(d, 24) fn z24(d: u64) -> u64 { vzero(d, 24); return 0; }
@span(d, 32) fn z32(d: u64) -> u64 { vzero(d, 32); return 0; }
@span(d, 48) fn z48(d: u64) -> u64 { vzero(d, 48); return 0; }
@span(d, 64) fn z64(d: u64) -> u64 { return vzero(d, 64); }
@span(d, 100) fn z100(d: u64) -> u64 { vzero(d, 100); return 0; }
@span(d, 256) fn z256(d: u64) -> u64 { vzero(d, 256); return 0; }

// A branch right on a test: vptest's flags jump directly (gen.tl t0_vtest
// as a comparison's setcc, t0_jfalse / && / ||).
@span(a, 32, b, 32) fn sel(a: u64, b: u64) -> u64 {
    if veq(a, b, 32) {
        return 7;
    }
    if viszero(a, 32) || viszero(b, 32) {
        return 8;
    }
    if !veq(a, b, 16) && veq(a + 16, b + 16, 16) {
        return 9;
    }
    return 10;
}

// Nine 64-byte buffers live at once, so the bases take every register a
// local can (rbx, r12 with its SIB byte, r13 with its disp8 0, r8 ...)
// and proven + C displacements: each form addresses them directly.
@trusted("test: nine 64-byte arena buffers") fn regs() -> u64 {
    let a = arena_alloc(64);
    let b = arena_alloc(64);
    let c = arena_alloc(64);
    let d = arena_alloc(64);
    let e = arena_alloc(64);
    let f = arena_alloc(64);
    let g = arena_alloc(64);
    let h = arena_alloc(64);
    let k = arena_alloc(64);
    let i = 0;
    let bad = 0;
    while i < 3 fuel 3 {
        store8(a + 40, i + 1);
        store8(a + 5, 7);
        vcopy(b, a, 64);
        vcopy(c + 16, b + 16, 48);
        vcopy(d, c, 64);
        vcopy(e + 32, d + 32, 32);
        vcopy(f, e, 64);
        vcopy(g + 8, f + 8, 32);
        vcopy(h, g, 64);
        vcopy(k, h, 64);
        // b = a; d = a past 16 bytes of zeros; f = a past 32; k and h zero
        // but for a's (zero) bytes 32..39
        if !veq(b, a, 64) || !veq(d + 16, a + 16, 48) || !viszero(d, 16) || veq(b, d, 64) {
            bad = bad + 1;
        }
        if !veq(f + 32, a + 32, 32) || !viszero(f, 32) || !viszero(k, 64) || !veq(h, k, 64) {
            bad = bad + 10;
        }
        vzero(e + 32, 32);
        vzero(f + 32, 32);
        if !viszero(e, 64) || !viszero(f, 64) || viszero(c, 64) || viszero(c + 32, 32) || !viszero(c, 16) {
            bad = bad + 100;
        }
        i = i + 1;
    }
    return bad;
}

@trusted("test: dispatch by size to the helpers") fn eqn(a: u64, b: u64, n: u64) -> u64 {
    if n == 16 { return eq16(a, b); }
    if n == 24 { return eq24(a, b); }
    if n == 32 { return eq32(a, b); }
    if n == 48 { return eq48(a, b); }
    if n == 64 { return eq64(a, b); }
    if n == 100 { return eq100(a, b); }
    return eq256(a, b);
}
@trusted("test: dispatch by size to the helpers") fn izn(a: u64, n: u64) -> u64 {
    if n == 16 { return iz16(a); }
    if n == 24 { return iz24(a); }
    if n == 32 { return iz32(a); }
    if n == 48 { return iz48(a); }
    if n == 64 { return iz64(a); }
    if n == 100 { return iz100(a); }
    return iz256(a);
}
@trusted("test: dispatch by size to the helpers") fn cpn(d: u64, s: u64, n: u64) -> u64 {
    if n == 16 { return cp16(d, s); }
    if n == 24 { return cp24(d, s); }
    if n == 32 { return cp32(d, s); }
    if n == 48 { return cp48(d, s); }
    if n == 64 { return cp64(d, s); }
    if n == 100 { return cp100(d, s); }
    return cp256(d, s);
}
@trusted("test: dispatch by size to the helpers") fn zn(d: u64, n: u64) -> u64 {
    if n == 16 { return z16(d); }
    if n == 24 { return z24(d); }
    if n == 32 { return z32(d); }
    if n == 48 { return z48(d); }
    if n == 64 { return z64(d); }
    if n == 100 { return z100(d); }
    return z256(d);
}

@total fn size(i: u64) -> u64 {
    if i == 0 { return 16; }
    if i == 1 { return 24; }
    if i == 2 { return 32; }
    if i == 3 { return 48; }
    if i == 4 { return 64; }
    if i == 5 { return 100; }
    return 256;
}

// Byte i of a test pattern (never zero).
fn pat(i: u64, k: u64) -> u64 {
    return ((i * 7 + k * 13) & 255) | 1;
}

@trusted("test: arena buffers of 600 bytes, offsets below 300") fn main() -> u64 {
    let a = arena_alloc(600);
    let b = arena_alloc(600);
    let si = 0;
    while si < 7 fuel 7 {
        let n = size(si);
        // a and b at odd offsets: no chunk is aligned
        let pa = a + 3;
        let pb = b + 5;
        let i = 0;
        while i < 600 fuel 600 {
            store8(a + i, pat(i, si));
            store8(b + i, 0);
            i = i + 1;
        }
        // copy: every byte of n, none past it
        cpn(pb, pa, n);
        i = 0;
        while i < 600 fuel 600 {
            let want = 0;
            if i >= 5 && i < 5 + n {
                want = pat(i - 2, si);
            }
            if load8(b + i) != want {
                return 10 + si;
            }
            i = i + 1;
        }
        if eqn(pa, pb, n) != 1 {
            return 20 + si;
        }
        // a difference at any one position
        i = 0;
        while i < n fuel 256 {
            store8(pb + i, load8(pb + i) ^ 128);
            if eqn(pa, pb, n) != 0 {
                return 30 + si;
            }
            store8(pb + i, load8(pb + i) ^ 128);
            i = i + 1;
        }
        // a difference just past n does not count
        store8(pb + n, load8(pa + n) ^ 1);
        if eqn(pa, pb, n) != 1 {
            return 40 + si;
        }
        // zero: every byte of n, none past it
        store8(pb - 1, 0x55);
        zn(pb, n);
        if load8(pb - 1) == 0 || load8(b + 5 + n) == 0 {
            return 50 + si;
        }
        if izn(pb, n) != 1 {
            return 60 + si;
        }
        i = 0;
        while i < n fuel 256 {
            store8(pb + i, 1 << (i & 7));
            if izn(pb, n) != 0 {
                return 70 + si;
            }
            store8(pb + i, 0);
            i = i + 1;
        }
        // memmove both ways: the source overlapping the destination
        i = 0;
        while i < 600 fuel 600 {
            store8(a + i, pat(i, si));
            i = i + 1;
        }
        cpn(a + 8, a, n);
        i = 0;
        while i < n fuel 256 {
            if load8(a + 8 + i) != pat(i, si) {
                return 80 + si;
            }
            i = i + 1;
        }
        i = 0;
        while i < 600 fuel 600 {
            store8(a + i, pat(i, si));
            i = i + 1;
        }
        cpn(a, a + 8, n);
        i = 0;
        while i < n fuel 256 {
            if load8(a + i) != pat(i + 8, si) {
                return 90 + si;
            }
            i = i + 1;
        }
        si = si + 1;
    }
    if regs() != 0 {
        return 99;
    }
    // sel: equal, one zero, low halves differ with high halves equal, other
    vzero(a, 64);
    vzero(b, 64);
    if sel(a, b) != 7 {
        return 100;
    }
    store8(b + 31, 1);
    if sel(a, b) != 8 {
        return 101;
    }
    store8(a, 1);
    store8(a + 31, 1);
    if sel(a, b) != 9 {
        return 102;
    }
    store8(a + 17, 1);
    if sel(a, b) != 10 {
        return 103;
    }
    return 0;
}
