// expect: exit 139
// A check is not moved above a raw load (which may fault first).
var a: [u64; 8];
fn main() -> u64 { let x = 4; let s = a[x]; s = s + load8(0); s = s + a[x + 5]; return s; }
@legacy;
