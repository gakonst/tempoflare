// expect: trap
// x % 5 can be 4.
var a: [u64; 4];
fn f(x: u64) -> u64 { return a[x % 5]; }
fn main() -> u64 { return f(4); }
@legacy;
