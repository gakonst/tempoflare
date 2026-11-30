// A global counter that a call in the body also stores (bump) is not
// capped by the body's own steps: g_c may grow by more than one per pass,
// so its step g_c = g_c + 1 stays unproven.
// Expected: tl0c: error 65 line 20
const N = 8;
var fk: [u64; N];
var cnt: [u64; N + 1];
var g_c: u64;
fn bump() -> u64 {
    if g_c < 1000 {
        g_c = g_c + 5;
    }
    return 0;
}
@total fn count() -> u64 {
    let i = 0;
    g_c = 0;
    while i < N fuel N {
        if fk[i] != 0 {
            g_c = g_c + 1;
            bump();
        }
        i = i + 1;
    }
    return cnt[g_c];
}
fn main() -> u64 {
    return count();
}
