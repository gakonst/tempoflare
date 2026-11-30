// @ensures(C when P): ok_ensures_when with a store to owed between the
// call and the branch, so the clause no longer speaks of the owed the
// branch reads and its index is not proven.
// Expected: tl0c: error 65 line 38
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
    owed = owed + 0;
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
