// The fix for tests/tl0/jit_none.tl: run_page has @jit(64), so each
// call2 in its code counts 64 instructions (not an assumption: the program
// checks its pages at setup, crypto/jit_bound.tl), and answer's bound is its
// own code plus run_page's, two calls of 64 among it. check0 counts it as
// jit_verified, not cost_assumed.
// Runs: exit 1 (argc() as the page: never called).
@jit(64, "the caller's page runs at most 64 instructions")
@trusted("calls the generated code at p, twice") fn run_page(p: u64) -> u64 {
    if p < 4096 {
        return 0;
    }
    return wadd(call2(p, 0, 0), call2(p, 1, 0));
}

@insns(400)
fn answer(p: u64) -> u64 {
    return run_page(p);
}

fn main() -> u64 {
    return wadd(answer(argc()), 1);
}
