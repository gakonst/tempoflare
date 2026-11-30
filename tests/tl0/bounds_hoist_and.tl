// expect: exit 1
// A check on the right of && is not moved above it.
var a: [u64; 8];
fn f(x: u64, c: u64) -> u64 { let s = a[x]; let t = c && a[x + 5] == 0; return s + t + 1; }
fn main() -> u64 { return f(4, 0); }
@legacy;
