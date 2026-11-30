// x < y gives x <= y, never y <= x. Rule mutation (sf_cmp_fact adding the
// relation the other way round) proved x - y.
// Expected: tl0c: error 65 line 6 (x - y)
fn f(x: u64, y: u64) -> u64 {
    if x < y {
        return x - y; // <- error
    }
    return 0;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return f(1, 2);
}
