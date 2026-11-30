// expect: error error 137
// A call through a pointer (call2) with no @jit on the function whose code
// it is in leaves the bound unbounded: a budget over it is 137.
@trusted("calls the generated code at p") fn run_page(p: u64) -> u64 {
    return call2(p, 0, 0);
}

@insns(100000)
fn answer(p: u64) -> u64 {
    return run_page(p);
}

fn main() -> u64 {
    return answer(argc());
}
