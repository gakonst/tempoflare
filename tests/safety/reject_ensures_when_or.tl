// @ensures(C when P) without a let: "settle(v) == 0 || .." gives no fact
// (a disjunction), so owed is unknown in the branch.
// Expected: tl0c: error 65 line 20
var owed: u64;
var buf: [u64; 4];

@ensures(owed == 0 when result == 0)
@modifies(owed)
fn settle(ok: u64) -> u64 {
    if ok == 0 {
        return 1;
    }
    owed = 0;
    return 0;
}

fn run(v: u64) -> u64 {
    owed = 3;
    if settle(v) == 0 || v == 9 {
        buf[owed + 1] = 1;
    }
    return 0;
}

fn main() -> u64 {
    return run(argc());
}
