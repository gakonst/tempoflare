// expect: error tl0c: error 25 line 3
// An array of 2^64 - 1 bytes: once a trap laying out the globals.
var b: [u8; 18446744073709551615];
fn main() -> u64 { return 0; }
@legacy;
