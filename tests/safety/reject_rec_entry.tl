// @rec: entering the cycle with a depth above N.
// Expected: tl0c: error 68 line 8
@rec(20) fn a(d: u64) -> u64 {
    if d == 0 { return 0; }
    return a(d - 1);
}
fn main() -> u64 {
    return a(21);
}
@legacy;
