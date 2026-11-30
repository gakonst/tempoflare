// Appending cells in slot order leaks the layout unless the list is then
// sorted by a key-independent order (@sorts): 207.
// Expected: tl0c: error 207 line 14
@deterministic;
const N = 64;
var k: u64;
@keyed(k) var tab: [u64; N];
var out: [u64; N];
@keyed(k) fn home(x: u64) -> u64 { return wmul(x ^ k, 0x9e3779b97f4a7c15) >> 58; }
@commutative fn list() -> u64 {
    let i = 0;
    let n = 0;
    while i < N fuel N {
        if tab[i] != 0 && n < N { out[n] = tab[i]; n = n + 1; }
        i = i + 1;
    }
    return n;
}
fn main() -> u64 { tab[home(3)] = 3; return list() - 1; }
@legacy;
