// A loop that breaks leaves with the body's state at the break, not the
// head's invariant: x is 1000 there, past arr's 100 entries.
// Expected: tl0c: error 65 line 18 (arr[x] unproven in @total w1)
const N = 100;
var arr: [u64; N];
var g: u64;
@total fn w1(c: u64) -> u64 {
    let x = 0;
    let i = 0;
    while i < N fuel N {
        if arr[i] == c {
            x = 1000;
            break;
        }
        x = 5;
        i = i + 1;
    }
    return arr[x];
}

fn main() -> u64 {
    return w1(g);
}
