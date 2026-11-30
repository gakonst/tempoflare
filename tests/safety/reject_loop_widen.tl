// The loop join widens a bound that still moves: n grows by one each pass
// until 1000, past what the join can follow, so after the loop fk[n]
// stays unproven.
// Expected: tl0c: error 65 line 16
const N = 16;
var fk: [u64; N];
@total fn count() -> u64 {
    let i = 0;
    let n = 0;
    while i < N fuel N {
        if fk[i] != 0 && n < 1000 {
            n = n + 1;
        }
        i = i + 1;
    }
    return fk[n];
}
fn main() -> u64 {
    return count();
}
