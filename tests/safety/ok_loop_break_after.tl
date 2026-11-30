// A loop that breaks keeps the head's facts of what it assigns only after
// its last break: i is at most N when the scan breaks, as at the head, so
// big[i] is in bounds (big has N + 1 entries).
// Runs: exit 0
const N = 100;
var arr: [u64; N];
var big: [u64; 101];
var g: u64;
@total fn w1(c: u64) -> u64 {
    let i = 0;
    while i < N fuel N {
        if arr[i] == c {
            break;
        }
        i = i + 1;
    }
    return big[i];
}
fn main() -> u64 {
    return w1(g);
}
