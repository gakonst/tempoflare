// expect: trap
// A moved check still traps.
var a: [u64; 8];
fn main() -> u64 { let x = 2; let s = a[x]; x = 3; s = s + a[x]; s = s + wadd(a[x + 1], 1); s = s + a[x + 5]; return s; }
@legacy;
