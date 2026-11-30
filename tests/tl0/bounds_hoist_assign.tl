// expect: exit 6
// A check is not moved above an assignment to its index.
var a: [u64; 8];
fn f(x0: u64) -> u64 { let x = x0; let s = a[x]; x = 0; a[x + 5] = 6; return s + a[x + 5]; }
fn main() -> u64 { return f(4); }
@legacy;
