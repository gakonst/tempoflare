// tvx: dv7 strict
// tvx: rm10 strict
// tvx: dv3 strict
// tvx: dvbig strict
// tvx: rmbig strict
// tvx: dz6 strict
// tvx: nz7 strict
// tvx: sys strict
// tvx: wr strict
// tvx: prot strict
// tvx: nargs strict
// tvx: alloc strict
// tvx: map strict
// tvx: c2 strict
// tvx: pf strict
// tvx:fn dz96 strict
// Division and remainder by constants (tl0c's magic multiply, both its
// 64-bit and 65-bit forms, and the divisibility test), syscall6, write,
// mprotect, argc, arena_alloc, mmap, call2 and prefetch.
var buf: [u8; 64];

fn dv7(x: u64) -> u64 {
    return x / 7;
}

fn rm10(x: u64) -> u64 {
    return x % 10;
}

fn dv3(x: u64, y: u64) -> u64 {
    return (x / 3) ^ (y / 641);
}

fn dvbig(x: u64) -> u64 {
    return x / 1000000007;
}

fn rmbig(x: u64) -> u64 {
    return x % 3000000019;
}

fn dz6(x: u64) -> u64 {
    if x % 6 == 0 {
        return 1;
    }
    return 2;
}

fn nz7(x: u64) -> u64 {
    return x % 7 != 0;
}

@trusted("test: a raw syscall") fn sys(a: u64, b: u64) -> u64 {
    return syscall6(39, a, b, 0, 1, 2, 3);
}

@trusted("test: write's buffer check kept") fn wr(off: u64, n: u64) -> u64 {
    return write(1, buf, off, n);
}

@trusted("test: mprotect") fn prot(a: u64, n: u64) -> u64 {
    return mprotect(a, n, 3);
}

fn nargs() -> u64 {
    return argc();
}

@trusted("test: the arena") fn alloc(n: u64) -> u64 {
    let p = arena_alloc(n);
    store64(p, n);
    return load64(p);
}

@trusted("test: mmap") fn map(n: u64) -> u64 {
    return mmap(n);
}

@trusted("test: call2") fn c2(f: u64, a: u64) -> u64 {
    return call2(f, a, 7);
}

@trusted("test: prefetch") fn pf(a: u64) -> u64 {
    prefetch(a);
    return a;
}

fn dz96(a: u64, b: u64) -> u64 {
    if b < a {
        return 0;
    }
    return (b - a) % 96 != 0;
}

fn dz96i(i: u64) -> u64 {
    if i >= 1000 {
        return 0;
    }
    return (i * 96) % 96 == 0;
}

@trusted("test: drives the rest") fn main() -> u64 {
    let n = argc();
    let s = 0;
    s = wadd(s, dv7(n));
    s = wadd(s, rm10(n));
    s = wadd(s, dv3(n, n));
    s = wadd(s, dvbig(n));
    s = wadd(s, rmbig(n));
    s = wadd(s, dz6(n));
    s = wadd(s, nz7(n));
    s = wadd(s, sys(n, n));
    s = wadd(s, wr(0, n));
    s = wadd(s, prot(n, n));
    s = wadd(s, nargs());
    s = wadd(s, alloc(n));
    s = wadd(s, map(n));
    s = wadd(s, c2(n, n));
    s = wadd(s, pf(n));
    s = wadd(s, dz96(n, 5));
    s = wadd(s, dz96i(n));
    return s;
}
@legacy;
