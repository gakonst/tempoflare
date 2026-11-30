// @pre(x < 8) must not hold for a y up to 8 (a rule mutation took hi <= 8 as < 8).
// Expected: tl0c: error 72 line 11
var a: [u64; 8];

@pre(x < 8) fn g(x: u64) -> u64 {
    return a[x];
}

fn f(y: u64) -> u64 {
    if y <= 8 {
        return g(y); // <- error
    }
    return 0;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return f(8);
}
