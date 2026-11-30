// expect: error error 60
// @jit and @cost do not go together: a @cost function's body (its calls
// among it) is never walked.
@jit(2, "the page is mov eax, 42; ret")
@cost(10, "one call")
@trusted("calls the generated code at p") fn run_page(p: u64) -> u64 {
    return call2(p, 0, 0);
}

fn main() -> u64 {
    return run_page(argc());
}
