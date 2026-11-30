// Accessor guards (tl0c/safety.tl sf_gd_call, gen.tl t0_gd_skip): an
// inlined @total accessor whose body starts with "if i > n || n - i < K
// { halt }" compiles without that if at a call where the checker proves
// i + K <= n: the arguments' intervals, or a relation an earlier call's
// guard left (the guard's block never returns, so a call that returned
// proves its i + K <= n until i or n is assigned). tlc build0 sums: "guards
// proven P kept K" (tests/safety/gd_sums.sums). Proven here: rmw's
// second load at so, both stores, the store at so + 8 after the load at
// so + 8, len's second call (k 16 under the first one's 24) and the load
// after it; main's and fixed's constant offsets under a known length.
// Kept: the first load at so and the first at so + 8 (stronger than the
// one before), the load inside the || (its relation does not outlive the
// operand), len's first call after so is assigned, and main's stores
// at so and so + 8. len has the "k > n - off" form, k a parameter.
// gd_fold_trap.tl halts where a kept
// guard fails. Runs: exit 42 (tests/tl0/gd_fold.tl).

var buf: [u8; 256];

@halts("stops the process") fn halt() -> ! {
    exit(7);
    return 0;
}

@halts("stops the process") @span(p, n) fn r64(p: u64, n: u64, i: u64) -> u64 {
    if i > n || n - i < 8 {
        return halt();
    }
    return load64(p + i);
}

@halts("stops the process") @span(p, n) fn w64(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i > n || n - i < 8 {
        return halt();
    }
    store64(p + i, v);
    return 0;
}

// The other form, "k > n - off" with k a parameter: its argument's
// largest value proves, its smallest is what a returned call leaves.
@halts("stops the process") fn len(n: u64, off: u64, k: u64) -> u64 {
    if off > n || k > n - off {
        return halt();
    }
    return k;
}

@span(p, n) fn rmw(p: u64, n: u64, so: u64, d: u64) -> u64 {
    let lo = r64(p, n, so);
    let hi = r64(p, n, so + 8);
    let nlo = wadd(lo, d);
    w64(p, n, so, nlo);
    w64(p, n, so + 8, wadd(hi, nlo < lo));
    let x = r64(p, n, so);
    if d == 0 || r64(p, n, so + 16) == 1 {
        x = wadd(x, 1);
    }
    so = so + 8;
    // kept, then proven: so + 24 <= n after the first
    let m = wadd(len(n, so, 24), len(n, so, 16));
    return wadd(x, wsub(r64(p, n, so), wsub(m, 40)));
}

@total @span(p, 64) fn fixed(p: u64) -> u64 {
    return wadd(r64(p, 64, 0), r64(p, 64, 56));
}

// argc() is 1: n 256 and so 16, values the checker cannot bound.
@trusted("test: a span length the checker cannot bound") fn main() -> u64 {
    let p = bufaddr(buf);
    let n = argc() * 256;
    let so = (argc() & 1) * 16;
    w64(p, n, so, 0xFFFFFFFFFFFFFFFF);
    w64(p, n, so + 8, 3);
    rmw(p, n, so, 1);
    // lo 0, hi 4 now; rmw again with d 5: lo 5, x 5, + hi 4 = 9
    let v = rmw(p, n, so, 5);
    w64(p, 256, 56, 33);
    return wadd(v, fixed(p));
}
