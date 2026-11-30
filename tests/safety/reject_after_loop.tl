// @after: the charge is in a loop body that may run zero times.
// Expected: tl0c: error 132 line 19
var gas: [u64; 1];
var warm: [u64; 8];
fn use(g: u64) -> u64 {
    gas[0] = gas[0] - g;
    return 1;
}
@after(use) fn cold(s: u64) -> u64 {
    warm[s & 7] = 1;
    return 1;
}
fn rd(s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 8 {
        use(1);
        i = i + 1;
    }
    return cold(s);
}
fn main() -> u64 {
    gas[0] = 10;
    return rd(1, 1) - 1;
}
@legacy;
