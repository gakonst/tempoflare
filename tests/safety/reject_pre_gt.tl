// @pre(x > 3) must not hold for a y from 3 (a rule mutation took lo >= 3 as > 3).
// Expected: tl0c: error 72 line 11
var a: [u64; 8];

@pre(x > 3) fn g(x: u64) -> u64 {
    return x - 4;
}

fn f(y: u64) -> u64 {
    if y >= 3 {
        return g(y); // <- error
    }
    return 0;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return f(3);
}
