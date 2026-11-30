// Iterating a keyed table in slot order outside its @keyed functions and
// outside a @commutative fold: the first live cell depends on the key. 206.
// Expected: tl0c: error 206 line 11
@deterministic;
const N = 64;
var k: u64;
@keyed(k) var tab: [u64; N];
@keyed(k) fn home(x: u64) -> u64 { return wmul(x ^ k, 0x9e3779b97f4a7c15) >> 58; }
fn first() -> u64 {
    let i = 0;
    while i < N fuel N {
        if tab[i] != 0 { return tab[i]; }
        i = i + 1;
    }
    return 0;
}
fn main() -> u64 { tab[home(3)] = 3; return first() - 3; }
@legacy;
