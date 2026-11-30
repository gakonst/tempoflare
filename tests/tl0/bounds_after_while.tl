// expect: trap
// After the loop i < 4 is false.
var a: [u64; 4];
fn main() -> u64 { let i = 0; while i < 4 fuel 10 { i = i + 1; } return a[i]; }
@legacy;
