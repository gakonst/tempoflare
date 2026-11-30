// !x holds only when x is 0: the checker must not take it as x != 0.
// Rule mutation (sf_atom with !x's polarity flipped) proved the division.
// Expected: tl0c: error 65 line 6 (100 / x)
fn f(x: u64) -> u64 {
    if !x {
        return 100 / x; // <- error
    }
    return 0;
}

fn main() -> u64 {
    return f(0);
}
