// expect: trap
// The loop bound i < 4 holds only until i is incremented.
var a: [u64; 4];
fn main() -> u64 { let i = 0; let s = 0; while i < 4 fuel 10 { i = i + 1; s = s + a[i]; } return s; }
@legacy;
