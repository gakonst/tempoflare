// Any other assignment of the counter in the body (here a copy from a
// table, which may hold anything) takes away the cap: c = c + 1 is unproven.
// Expected: tl0c: error 65 line 12
const N = 8;
var fk: [u64; N];
var cnt: [u64; N + 1];
@total fn count() -> u64 {
    let i = 0;
    let c = 0;
    while i < N fuel N {
        if fk[i] != 0 {
            c = c + 1;
        } else {
            c = fk[i];
        }
        i = i + 1;
    }
    return cnt[c];
}
fn main() -> u64 {
    return count();
}
