// @bound on a @rec cycle whose cost saturates (a fuel loop around it): the
// depth is proven, but the cycle stays recursive for @bound.
// Expected: tl0c: error 63 line 5
var prog: [u8; 64];
@bound(1000) @rec(40) @pre(r >= 2) fn run(r: u64, pc: u64) -> u64 {
    let p = pc;
    while p < 64 fuel 1099511627776 {
        let s = step(r - 1, prog[p]);
        if s != 0 { return s; }
        p = p + 1;
    }
    return 0;
}
@rec(40) @pre(r >= 1) fn step(r: u64, op: u64) -> u64 {
    if op == 2 && r >= 3 { return run(r - 1, 32); }
    return 0;
}
fn main() -> u64 { prog[0] = 2; return run(30, 0); }
