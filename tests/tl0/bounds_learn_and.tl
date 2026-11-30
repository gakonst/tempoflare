// expect: trap
// A check on the right of && bounds nothing after the &&.
var a: [u64; 8];
fn f(c: u64, o: u64) -> u64 { let s = 0; if c == 1 && a[o + 4] == 0 { s = 1; } return s + a[o]; }
fn main() -> u64 { return f(1, 3) + f(0, 9); }
@legacy;
