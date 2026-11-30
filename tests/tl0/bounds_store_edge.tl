// expect: trap
// A store through a register-cached index at the length.
var a: [u8; 16];
fn main() -> u64 { let i = 0; while i < 17 fuel 20 { a[i] = i; i = i + 1; } return 0; }
@legacy;
