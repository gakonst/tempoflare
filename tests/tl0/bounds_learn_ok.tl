// expect: exit 51
// After a[o + 4] passes, a[o] .. a[o + 4] are in range for every o.
var a: [u64; 8];
fn f(o: u64) -> u64 { let s = a[o + 4]; let i = 0; while i < 4 fuel 5 { a[o + i] = o + i; i = i + 1; } return s + a[o] + a[o + 1] + a[o + 2] + a[o + 3]; }
fn main() -> u64 { a[7] = 8; let s = f(3); return s + f(0) + f(1); }
@legacy;
