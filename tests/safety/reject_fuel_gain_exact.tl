// The cap is entry + fuel * sum, no tighter: two conditional steps of 1
// may both run on all N passes, so c may be 2 N and cnt (2 N entries,
// indexes below 2 N) is not proven.
// Expected: tl0c: error 65 line 20
const N = 8;
var fk: [u64; N];
var cnt: [u64; 2 * N];
@total fn count() -> u64 {
    let i = 0;
    let c = 0;
    while i < N fuel N {
        if fk[i] != 0 {
            c = c + 1;
        }
        if fk[i] > 1 {
            c = c + 1;
        }
        i = i + 1;
    }
    return cnt[c];
}
fn main() -> u64 {
    return count();
}
