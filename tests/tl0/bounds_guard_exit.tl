// expect: exit 7
// if x >= N { return; } bounds x after it.
var a: [u64; 4];
fn f(x: u64) -> u64 { if x >= 4 { return 5; } a[x] = x; return a[x]; }
fn main() -> u64 { return f(4) + f(2); }
@legacy;
