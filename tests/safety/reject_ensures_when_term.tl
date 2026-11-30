// @ensures(C when P): a when-condition reads the state on entry or the
// result, never a bare global.
// Expected: tl0c: error 134 line 7: @ensures when-condition term is not result, a parameter, a number, a const or old(x) +/- K
var owed: u64;
var mode: u64;

@ensures(owed == 0 when mode == 1)
fn settle() -> u64 {
    owed = 0;
    return 0;
}

fn main() -> u64 {
    return settle();
}
