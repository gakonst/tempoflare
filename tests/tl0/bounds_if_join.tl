// expect: trap
// A bounded local changed in one branch of an if is unbounded after it.
var a: [u64; 4];
fn f(c: u64) -> u64 { let x = 2; if c { x = 9; } return a[x]; }
fn main() -> u64 { return f(1); }
@legacy;
