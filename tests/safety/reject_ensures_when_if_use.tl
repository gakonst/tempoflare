// @ensures(C when P) without a let: ok_ensures_when_if without settle's
// first clause, so the then branch knows nothing of owed.
// Expected: tl0c: error 65 line 27
var owed: u64;
var steps: u64;
var buf: [u64; 4];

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

fn run(v: u64) -> u64 {
    owed = 3;
    steps = 0;
    if settle(v) == 0 {
        buf[owed] = 1;
        buf[steps] = 2;
    } else {
        buf[owed] = 3;
    }
    if 0 != settle(v) {
        buf[owed] = 3;
    }
    return buf[1];
}

fn main() -> u64 {
    return run(argc());
}
