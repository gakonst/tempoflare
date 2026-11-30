// expect: error error 137
// A call through a pointer just before an inlined @cost body is still in
// the caller's code: without @jit it leaves the bound unbounded (137).
@cost(5, "returns at once")
fn tiny(x: u64) -> u64 {
    return x;
}

@trusted("calls the generated code at p, then tiny") fn run_page(p: u64) -> u64 {
    let r = call2(p, 0, 0);
    return tiny(r);
}

@insns(100000)
fn answer(p: u64) -> u64 {
    return run_page(p);
}

fn main() -> u64 {
    return answer(argc());
}
