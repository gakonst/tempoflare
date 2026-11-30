// expect: error error 60
// @jit needs its reason.
@jit(2)
@trusted("calls the generated code at p") fn run_page(p: u64) -> u64 {
    return call2(p, 0, 0);
}

fn main() -> u64 {
    return run_page(argc());
}
