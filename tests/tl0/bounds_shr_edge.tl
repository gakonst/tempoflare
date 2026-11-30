// expect: trap
// x >> 61 can be 7.
var a: [u64; 7];
fn f(x: u64) -> u64 { return a[x >> 61]; }
fn main() -> u64 { return f(18446744073709551615); }
@legacy;
