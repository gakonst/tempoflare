// @jit(C + K * p, "reason"): the form is linear in the function's
// parameters, and a call substitutes its arguments as for a linear @cost (a
// caller's own parameter stays symbolic, a constant counts at its value);
// the program checks each page at setup (crypto/jit_bound.tl), so it counts
// as jit_verified, not cost_assumed. twice is within 120 + 6 * n for every
// n, fixed (n = 40) within 400.
// Runs: exit 1 (argc() as the page: never called).
@jit(10 + 3 * n, "the page runs a 3-instruction loop n times")
@trusted("calls the generated code at p with n") fn run_page(p: u64, n: u64) -> u64 {
    if p < 4096 {
        return 0;
    }
    return call2(p, n, 0);
}

@insns(120 + 6 * n)
fn twice(p: u64, n: u64) -> u64 {
    return wadd(run_page(p, n), run_page(p, n));
}

@insns(400)
fn fixed(p: u64) -> u64 {
    return twice(p, 40);
}

fn main() -> u64 {
    return wadd(fixed(argc()), 1);
}
