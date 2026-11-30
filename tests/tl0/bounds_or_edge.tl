// expect: trap
// The left of || is false when its right runs.
var a: [u64; 4];
fn f(i: u64) -> u64 { if i < 2 || a[i] == 0 { return 1; } return 0; }
fn main() -> u64 { return f(4); }
@legacy;
