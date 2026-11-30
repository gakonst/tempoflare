// @rec(N): recursion with a depth parameter that drops by one at every
// call around the cycle and enters at most N, so the cost is bounded and
// the depth guard proven (a linear walk, a binary tree, mutual recursion).
// Runs: exit 0.
var buf: [u8; 64];
@rec(32) @total fn walk(d: u64, i: u64) -> u64 {
    if d == 0 { return 0; }
    if i >= 64 { return 0; }
    return wadd(buf[i], walk(d - 1, i + 1));
}
@bound(300) @total fn top() -> u64 { return walk(32, 0); }
@rec(10) fn tree(d: u64) -> u64 {
    if d == 0 { return 1; }
    return wadd(tree(d - 1), tree(d - 1));
}
@bound(15000) fn top2() -> u64 { return tree(10); }
@rec(20) fn ping(d: u64) -> u64 { if d == 0 { return 0; } return pong(d - 1); }
@rec(20) fn pong(d: u64) -> u64 { if d == 0 { return 1; } return ping(d - 1); }
fn main() -> u64 { return wadd(top(), top2()) - 1024 + wadd(ping(20), pong(20)) - 1; }
@legacy;
