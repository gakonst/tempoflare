// A "fold" that stops at the first match is order-observable: 207.
// Expected: tl0c: error 207 line 12
@deterministic;
const N = 64;
var k: u64;
@keyed(k) var tab: [u64; N];
@keyed(k) fn home(x: u64) -> u64 { return wmul(x ^ k, 0x9e3779b97f4a7c15) >> 58; }
@commutative fn any_big() -> u64 {
    let i = 0;
    let r = 0;
    while i < N fuel N {
        if tab[i] > 100 { r = tab[i]; break; }
        i = i + 1;
    }
    return r;
}
fn main() -> u64 { tab[home(3)] = 3; return any_big(); }
@legacy;
