// @ensures (tl0c/ensures.tl): the clause promises the cursor never moves
// backwards, and one path rewinds it.
// expect: error error 130 line 16: @ensures(cursor >= old(cursor)) not proven at this return
var cursor: u64;

@ensures(cursor >= old(cursor))
fn advance(n: u64) -> u64 {
    if n > 100 {
        return 0;
    }
    if cursor < 1000000 {
        cursor = cursor + n;
        return 1;
    }
    cursor = 0;
    return 2;
}

fn main() -> u64 {
    return advance(3);
}
