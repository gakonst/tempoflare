// @after: the cold check runs before the static warm charge (from T4 the
// reference charges the static part first: np_sload's order).
// Expected: tl0c: error 132 line 15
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
fn sload(s: u64) -> u64 {
    if cold(s) == 0 {
        return 0;
    }
    return use(100);
}
fn main() -> u64 {
    gas[0] = 1000;
    return sload(1) - 1;
}
@legacy;
