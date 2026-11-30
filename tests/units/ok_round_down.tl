// Rounding a quantity down to a multiple keeps its unit: off - off % 8 and
// len - (len & 7). Runs: exit 0.
unit Len;
unit Off + Len;
fn down(off: Off, n: Len) -> Off {
    let a = off - off % 8;
    let m: Len = n - (n & 7);
    return a + m;
}
fn main() -> u64 {
    return down(13, 9) - 16;
}
@legacy;
