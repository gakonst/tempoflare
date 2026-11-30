// @ensures(C when P): the clause's condition can hold at the early return
// (result 0), where owed is not cleared.
// Expected: tl0c: error 130 line 9: @ensures(owed == 0 when result == 0) not proven at this return
var owed: u64;

@ensures(owed == 0 when result == 0)
fn settle(k: u64) -> u64 {
    if k > 5 {
        return 0;
    }
    if k > 2 {
        return 1;
    }
    owed = 0;
    return 0;
}

fn main() -> u64 {
    owed = 1;
    return settle(1);
}
