// A keyed table: its own @keyed(k) functions read the key and probe; a
// @commutative fold counts its live cells; deterministic code only calls
// them. The key is stored once from the world's rand.
@deterministic;
world os { rand: rnd; }
const N = 64;
var k: u64;
@keyed(k) var tab: [u64; N];
var rb: [u8; 8];
fn rnd() -> u64 {
    syscall6(318, bufaddr(rb), 8, 0, 0, 0, 0);
    return load64(bufaddr(rb));
}
@keyed(k) fn home(x: u64) -> u64 { return wmul(x ^ k, 0x9e3779b97f4a7c15) >> 58; }
@keyed(k) fn put1(x: u64) -> u64 {
    let i = home(x);
    let n = 0;
    while n < N && tab[i] != 0 fuel N {
        if tab[i] == x { return 0; }
        i = (i + 1) & (N - 1);
        n = n + 1;
    }
    if n == N { return 0; }
    tab[i] = x;
    return 1;
}
@commutative fn live() -> u64 {
    let c = 0;
    let i = 0;
    while i < N fuel N {
        if tab[i] != 0 { c = c + 1; }
        i = i + 1;
    }
    return c;
}
fn main() -> u64 {
    k = rnd();
    put1(5);
    put1(9);
    put1(5);
    return live() - 2;
}
@legacy;
