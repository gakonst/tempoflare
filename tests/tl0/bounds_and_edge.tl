// expect: trap
// i < 5 on the left of && does not keep i below 4.
var a: [u64; 4];
fn f(i: u64) -> u64 { if i < 5 && a[i] == 0 { return 1; } return 0; }
fn main() -> u64 { return f(4); }
@legacy;
