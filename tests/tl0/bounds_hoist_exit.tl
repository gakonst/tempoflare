// expect: exit 3
// A check is not moved above an exit.
var a: [u64; 8];
fn main() -> u64 { let x = 4; let s = a[x]; exit(3); s = s + a[x + 5]; return s; }
@legacy;
