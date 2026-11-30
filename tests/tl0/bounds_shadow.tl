// expect: trap
// A shadowing local is not the loop's bounded i.
var a: [u64; 4];
fn main() -> u64 { let i = 0; let s = 0; while i < 4 fuel 10 { let i = 7; s = s + a[i]; } return s; }
@legacy;
