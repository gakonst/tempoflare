// @after: use() runs on one branch only, so the cold read after the if
// may run without the charge.
// Expected: tl0c: error 132 line 20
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
fn rd(s: u64, metered: u64) -> u64 {
    if metered == 1 {
        use(1);
    } else {
        gas[0] = gas[0];
    }
    return cold(s);
}
fn main() -> u64 {
    gas[0] = 10;
    return rd(1, 1) - 1;
}
@legacy;
