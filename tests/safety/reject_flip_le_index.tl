// A number on the left: 8 <= x is x >= 8, not x <= 8. A rule mutation of
// sf_flip (LE left unflipped) proved a[x] for an array of 9.
// Expected: tl0c: error 65 line 8 (a[x])
var a: [u64; 9];

fn g(x: u64) -> u64 {
    if 8 <= x {
        return a[x]; // <- error
    }
    return 0;
}

@trusted("an unchecked caller") fn main() -> u64 {
    return g(9);
}
