// @ensures(C when P) (tl0c/ensures.tl): settle's two clauses split on its
// result, and run assumes each only on the branch that narrows r until its
// condition holds: owed == 0 and steps == old(steps) + 1 bound buf's
// indexes under "if r == 0", owed == old(owed) under the else (deleting
// the first clause is reject_ensures_when_use's 65). pick's condition is
// on a parameter: the call pick(0, v) proves it, so result <= 3 bounds the
// last index. Each clause holds vacuously at the returns that disprove its
// condition.
// Runs: exit 2
var owed: u64;
var steps: u64;
var buf: [u64; 4];

@ensures(owed == 0 && steps == old(steps) + 1 when result == 0)
@ensures(owed == old(owed) && steps == old(steps) when result != 0)
@modifies(owed, steps)
fn settle(ok: u64) -> u64 {
    if ok == 0 {
        return 1;
    }
    if steps >= 1000 {
        return 2;
    }
    owed = 0;
    steps = steps + 1;
    return 0;
}

@ensures(result <= 3 when wide == 0)
fn pick(wide: u64, x: u64) -> u64 {
    if wide == 0 {
        return x & 3;
    }
    return x;
}

fn run(v: u64) -> u64 {
    owed = 3;
    steps = 0;
    let r = settle(v);
    if r == 0 {
        buf[owed] = 1;
        buf[steps] = 2;
    } else {
        buf[owed] = 3;
    }
    return buf[pick(0, v)];
}

fn main() -> u64 {
    return run(1);
}
