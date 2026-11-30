// expect: exit 5
// A check inside a call's arguments is not moved past the call.
var a: [u64; 8];
fn g(v: u64) -> u64 { exit(5); return v; }
fn main() -> u64 { let x = 4; let s = g(a[x]) + a[x + 5]; return s; }
@legacy;
