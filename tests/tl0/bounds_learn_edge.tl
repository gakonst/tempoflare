// expect: trap
// A passed check of a[o] bounds o by 7, not o + 3.
var a: [u64; 8];
fn f(o: u64) -> u64 { let s = a[o]; s = s + a[o + 1]; return s + a[o + 3]; }
fn main() -> u64 { return f(5); }
@legacy;
