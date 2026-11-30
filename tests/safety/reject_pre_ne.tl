// @pre(x != 4) must not hold for a y up to 4 (a rule mutation took hi <= 4 as < 4).
// Expected: tl0c: error 72 line 11
var a: [u64; 8];

@pre(x != 4) fn g(x: u64) -> u64 {
    return x;
}

fn f(y: u64) -> u64 {
    if y <= 4 {
        return g(y); // <- error
    }
    return 0;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return f(4);
}
