// expect: exit 2
// A check inside an if is not moved above it.
var a: [u64; 8];
fn f(x: u64, c: u64) -> u64 { let s = a[x]; if c { s = a[x + 5]; } return s + 2; }
fn main() -> u64 { return f(4, 0); }
@legacy;
