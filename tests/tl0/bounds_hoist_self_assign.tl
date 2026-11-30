// expect: exit 7
// x = a[x] changes x before the next statement's a[x + 5].
var a: [u64; 8];
fn f(x0: u64) -> u64 { let x = x0; x = a[x]; a[x + 5] = 7; return a[x + 5]; }
fn main() -> u64 { return f(4); }
@legacy;
