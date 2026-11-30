// @rec: a recursive call that does not pass depth - 1.
// Expected: tl0c: error 69 line 5
@rec(20) fn a(d: u64) -> u64 {
    if d == 0 { return 0; }
    return a(d);
}
fn main() -> u64 { return a(20); }
@legacy;
