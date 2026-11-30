// expect: trap
// A check inside an if bounds nothing after it.
var a: [u64; 8];
fn f(c: u64, o: u64) -> u64 { let s = 0; if c { s = a[o + 4]; } return s + a[o + 1]; }
fn main() -> u64 { return f(1, 3) + f(0, 7); }
@legacy;
