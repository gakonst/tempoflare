// A number on the left: 8 <= x is x >= 8, not x > 8. A rule mutation of
// sf_flip (LT not flipped first) proved x - 9.
// Expected: tl0c: error 65 line 6 (x - 9)
fn f(x: u64) -> u64 {
    if 8 <= x {
        return x - 9; // <- error
    }
    return 0;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return f(8);
}
