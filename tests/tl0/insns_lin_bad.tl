// expect: error error 60
// A linear budget names only the function's parameters, at most one per
// term.
@insns(10 + 2 * q)
fn f(n: u64) -> u64 {
    return n;
}

fn main() -> u64 {
    return f(1);
}
