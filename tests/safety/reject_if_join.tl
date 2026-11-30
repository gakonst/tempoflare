// The if join keeps every branch that reaches the end: the else branch
// sets i to 16, one past the table, so fo[i] stays unproven.
// Expected: tl0c: error 65 line 14
const N = 16;
var fo: [u64; N];
@total fn pick(a: u64) -> u64 {
    let i = 0;
    if a < 4 {
        i = a;
    } else {
        i = 16;
    }
    let j = i;
    return fo[j];
}
fn main() -> u64 {
    return pick(3);
}
