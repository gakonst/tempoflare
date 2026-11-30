// expect: trap
// An inlined result joined from two returns keeps no stale bound: the
// index 1000 (first return) is checked and traps, though the last return
// is x & 1.
var a: [u64; 8];
fn small(x: u64) -> u64 { if x == 0 { return 1000; } return x & 1; }
fn main() -> u64 { return a[small(0)]; }
@legacy;
