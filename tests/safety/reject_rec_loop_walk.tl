// @rec through a loop (ok_rec_loop.tl) whose step calls a recursion that is
// not @trusted and has no depth parameter: walk stays an error (67) even
// though the cycle's own depth is proven.
// Expected: tl0c: error 67 line 6
var prog: [u8; 64];
fn walk(i: u64) -> u64 {
    if i >= 64 || prog[i] == 0 { return 0; }
    return walk(i + 1);
}
@rec(40) @pre(r >= 2) fn run(r: u64, pc: u64) -> u64 {
    let p = pc;
    while p < 64 fuel 1099511627776 {
        let op = prog[p];
        if op == 0 { return 0; }
        let s = step(r - 1, op);
        if s != 0 { return s; }
        p = p + 1;
    }
    return 0;
}
@rec(40) @pre(r >= 1) fn step(r: u64, op: u64) -> u64 {
    if op == 2 && r >= 3 {
        return run(r - 1, 32);
    }
    if op == 3 {
        return walk(0);
    }
    return 0;
}
fn main() -> u64 {
    prog[0] = 1;
    prog[1] = 2;
    prog[2] = 3;
    prog[32] = 1;
    return run(40, 0);
}
