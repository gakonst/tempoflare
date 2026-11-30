// expect: trap
// i <= 4 lets i reach 4.
var a: [u64; 4];
fn main() -> u64 { let i = 0; let s = 0; while i <= 4 fuel 10 { s = s + a[i]; i = i + 1; } return s; }
@legacy;
