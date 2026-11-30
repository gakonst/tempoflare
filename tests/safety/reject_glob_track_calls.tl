// A scalar global the checker tracks like a local after a store is still a
// global for the store-join of #311's inference: both stores (4, then 8)
// reach f, so b0[g0] (length 5) is unproven, error 65. Before the fix the
// second store was missed and f was accepted.
var b0: [u8; 5];
var g0: u64;

fn f(p1: u64) -> u64 {
    p1 = g0;
    return b0[p1];
}

fn main() -> u64 {
    g0 = 4;
    if f(1) == 9 {
        return 1;
    }
    g0 = 8;
    return f(2);
}
