// expect: exit 9
// Code after a return does not run, so its checks are not moved.
var a: [u64; 8];
fn f(x: u64) -> u64 { if x < 100 { return a[x]; a[x + 5] = 1; } return 0; }
fn main() -> u64 { a[4] = 9; return f(4); }
@legacy;
