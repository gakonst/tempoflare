// expect: trap
// x == 4 bounds x by 4, not below it.
var a: [u64; 4];
fn f(x: u64) -> u64 { if x == 4 { return a[x]; } return 0; }
fn main() -> u64 { return f(4); }
@legacy;
