// expect: trap
var b: u8;
fn main() -> u64 { b = 255; let x = 1; b = b + x; return 0; }
@legacy;
