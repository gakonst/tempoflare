// expect: exit 4
// A check is not moved above a call (which may exit).
var a: [u64; 8];
fn f() -> u64 { exit(4); return 0; }
fn main() -> u64 { let x = 4; let s = a[x]; f(); s = s + a[x + 5]; return s; }
@legacy;
