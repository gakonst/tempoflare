// @pre(x == 4) must not hold for a y in [4, 5] (a rule mutation needed only one side exact).
// Expected: tl0c: error 72 line 11
var a: [u64; 8];

@pre(x == 4) fn g(x: u64) -> u64 {
    return x - 4;
}

fn f(y: u64) -> u64 {
    if y >= 4 && y <= 5 {
        return g(y); // <- error
    }
    return 0;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return f(4) ^ f(5);
}
