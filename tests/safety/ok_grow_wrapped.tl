// A buffer grown on a high-water mark through a checked sizing function
// (tl0c/safety.tl, guarded blocks): grow() is @total, so it maps through an
// @trusted allocation wrapper (mm, as node/hex.tl's nd_mmap) rather than the
// intrinsic, and its caller's "if n > cap" block is still not run-phase
// allocation (61), as node/pc_zone.tl's zc_scratch over zc_region was.
// Runs: exit 42
var hb: [u8; 8];
var buf: u64;
var cap: u64;

@trusted("mmap maps at least n bytes") @span(return, n) fn mm(n: u64) -> u64 {
    return mmap(n);
}

@trusted("base maps n bytes; off <= n and k <= n - off (halts otherwise)") @span(base, n, return, k) fn sl(base: u64, n: u64, off: u64, k: u64) -> u64 {
    if off > n || k > n - off {
        return syscall6(60, 99, 0, 0, 0, 0, 0);
    }
    return base + off;
}

@total @span(return, n) fn grow(n: u64) -> u64 {
    let c = 4096;
    let k = 0;
    while k < 47 && c < n fuel 64 {
        c = wmul(c, 2);
        k = k + 1;
    }
    let m = c;
    if m < n {
        return sl(bufaddr(hb), 8, 0, n);
    }
    return mm(m);
}

@run fn on_msg(n: u64) -> u64 {
    if n > cap {
        buf = grow(n);
        cap = n;
    }
    store8(buf, n & 255);
    return load8(buf);
}

fn main() -> u64 {
    on_msg(10);
    on_msg(5000);
    return on_msg(42);
}
@legacy;
