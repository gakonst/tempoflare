// expect: exit 8
// let x after the check names another x.
var a: [u64; 8];
fn f(x: u64) -> u64 { let s = a[x]; let x = 1; a[x + 5] = 8; return s + a[x + 5]; }
fn main() -> u64 { return f(4); }
@legacy;
