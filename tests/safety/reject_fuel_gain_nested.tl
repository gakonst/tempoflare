// A step inside a nested loop runs up to the inner fuel per outer pass, so
// sf_gain_ok gives no cap: c reaches 4 * 4 = 16 though cnt has 5 entries,
// and c = c + 1 (unbounded c) stays unproven.
// Expected: tl0c: error 65 line 14
const N = 4;
var fk: [u64; N];
var cnt: [u64; N + 1];
@total fn count() -> u64 {
    let i = 0;
    let c = 0;
    while i < N fuel N {
        let j = 0;
        while j < N fuel N {
            c = c + 1;
            j = j + 1;
        }
        i = i + 1;
    }
    return cnt[c];
}
fn main() -> u64 {
    return count();
}
