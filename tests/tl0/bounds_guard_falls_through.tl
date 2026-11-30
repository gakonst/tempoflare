// expect: trap
// if x >= N bounds x after it only when its block always leaves.
var a: [u64; 4];
fn f(x: u64) -> u64 { let y = 0; if x >= 4 { y = 1; } return a[x] + y; }
fn main() -> u64 { return f(4); }
@legacy;
