// @ensures(C when P) (tl0c/ensures.tl): take reports whether it consumed
// a slot; the caller indexes ring with the cursor only on the branch where
// the clause says the cursor stayed below the ring's size.
// expect: exit 7
var ring: [u64; 8];
var cursor: u64;

@ensures(cursor < 8 && cursor == old(cursor) + 1 when result == 1)
@ensures(cursor == old(cursor) when result == 0)
@modifies(cursor)
fn take() -> u64 {
    if cursor >= 7 {
        return 0;
    }
    cursor = cursor + 1;
    return 1;
}

fn main() -> u64 {
    let n = 0;
    while n < 20 fuel 20 {
        let r = take();
        if r == 1 {
            ring[cursor] = cursor;
        }
        n = n + 1;
    }
    return ring[7];
}
