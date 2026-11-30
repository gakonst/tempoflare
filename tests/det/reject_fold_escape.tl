// A call to an escaped function inside a commutative fold's loop is output
// the fold cannot order: 207.
// Expected: tl0c: error 207 line 15
@deterministic;
var key: u64;
@keyed(key) var tab: [u64; 8];
@nondeterministic("reads the pid for a trace line") fn note(v: u64) -> u64 {
    syscall6(39, v & 0, 0, 0, 0, 0, 0);
    return 0;
}
@commutative fn sum() -> u64 {
    let s = 0;
    let i = 0;
    while i < 8 fuel 8 {
        note(tab[i]);
        s = s ^ tab[i];
        i = i + 1;
    }
    return s;
}
fn main() -> u64 { return sum() & 0; }
@legacy;
