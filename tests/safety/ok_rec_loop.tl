// @rec through a loop: an interpreter-shaped cycle (run loops over steps,
// a step may call run one level down) whose loop fuel saturates the cost,
// and whose step calls a recursion it does not bound (a @trusted walk). The
// depth is still proven, so the members check with checks on by default;
// only a @bound on them would fail (62, 63). Runs: exit 0.
var prog: [u8; 64];
@trusted("a walk without a depth parameter: the callee's own business") fn walk(i: u64) -> u64 {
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
