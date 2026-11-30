// @ensures: the owed step is cleared on one path only, so the clause is
// not proven at the early return.
// Expected: tl0c: error 130 line 9: @ensures(owed == 0) not proven at this return
var owed: u64;

@ensures(owed == 0)
fn step(k: u64) -> u64 {
    if k == 0 {
        return 0;
    }
    owed = 0;
    return 1;
}

fn main() -> u64 {
    owed = 1;
    return step(1) - 1;
}
