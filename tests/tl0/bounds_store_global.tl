// expect: trap
// A global byte store of 256.
var g: u8;
var h: u64;
fn main() -> u64 { h = 300; g = 255; g = h - 44; return 0; }
@legacy;
