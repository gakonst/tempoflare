// expect: trap
// A byte store of a computed value above 255 into a folded address.
var a: [u8; 4];
var g: u8;
fn f(x: u64, i: u64) -> u64 { a[i] = x & 255; a[i] = x; return 0; }
fn main() -> u64 { g = 7 & 255; f(255, 3); return f(256, 2); }
@legacy;
