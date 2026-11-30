// expect: trap
// x & 4 can be 4: not below an array of 4.
var a: [u64; 4];
fn f(x: u64) -> u64 { return a[x & 4]; }
fn main() -> u64 { return f(4); }
@legacy;
