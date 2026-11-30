// expect: exit 7
// Accessor guards the checker does not prove stay (tl0c/safety.tl
// sf_gd_call): a guard stronger than the one before it (so + 4 after so),
// and one whose relation came from a call in a branch that did not run (it
// does not outlive the branch), and len's "k > n - off" with a larger k.
// With n 8, len's guard for k 12 halts (exit 7); folded, main would
// return 0.
// gd_fold.tl has the guards the checker proves.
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

@halts("stops the process") fn len(n: u64, off: u64, k: u64) -> u64 {
    if off > n || k > n - off {
        return halt();
    }
    return k;
}

@span(p, n) fn two(p: u64, n: u64, so: u64, a: u64) -> u64 {
    let x = r64(p, n, so);
    if a == 5 {
        x = wadd(x, r64(p, n, so + 8));
    }
    // len(n, so, 4) leaves so + 4 <= n, which does not prove so + 12
    let m = wadd(len(n, so, 4), len(n, so, 12));
    return wadd(x, wadd(m, r64(p, n, so + 4)));
}

// argc() is 1: n 8 and so 0, values the checker cannot bound.
@trusted("test: a span length the checker cannot bound") fn main() -> u64 {
    let n = argc() * 8;
    let so = (argc() & 1) * 0;
    two(bufaddr(buf), n, so, argc());
    return 0;
}
