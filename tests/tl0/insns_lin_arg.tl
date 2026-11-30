// expect: error error 137
// A callee with a linear bound, called with an argument of unknown bound:
// that call has none (137 under a constant budget).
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
