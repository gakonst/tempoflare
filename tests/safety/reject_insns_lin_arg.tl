// A callee whose bound is linear in its parameter (@cost(4 + 2 * k)),
// called with an argument nothing bounds (from argc): that call has no
// bound, so walk's constant budget is 137, naming the size and the call.
@cost(4 + 2 * k, "aara: one store per word")
fn fill(k: u64) -> u64 {
    return k;
}

@insns(1000)
fn walk(n: u64) -> u64 {
    return fill(n);
}

fn main() -> u64 {
    return walk(argc());
}
