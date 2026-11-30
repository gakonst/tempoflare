// The guard bounds a + c, not a + b: the sum a + b stays a trap site.
// Expected: tl0c: error 65 line 7
@total fn add_wrong(a: u64, b: u64, c: u64) -> u64 {
    if a > 18446744073709551615 - c {
        return 0;
    }
    return a + b;
}
fn main() -> u64 {
    return add_wrong(1, 2, 3) - 3;
}
@legacy;
