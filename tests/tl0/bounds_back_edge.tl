// expect: trap
// x is bounded on entry, but the loop changes it before the next a[x].
var a: [u64; 4];
fn main() -> u64 { let x = 3; let j = 0; let s = 0; while j < 2 fuel 5 { s = s + a[x]; x = x + 1; j = j + 1; } return s; }
@legacy;
