// @after names a function that does not exist.
// Expected: tl0c: error 134 line 4
var warm: [u64; 8];
@after(charge) fn cold(s: u64) -> u64 {
    warm[s & 7] = 1;
    return 1;
}
fn main() -> u64 {
    return cold(1) - 1;
}
@legacy;
