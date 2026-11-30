// expect: trap
// i < 4 makes i + 1 at most 4.
var a: [u64; 4];
fn main() -> u64 { let i = 0; let s = 0; while i < 4 fuel 10 { s = s + a[i + 1]; i = i + 1; } return s; }
@legacy;
