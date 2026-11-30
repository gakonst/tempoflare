// expect: trap
// A byte can be 255: past an array of 255.
var a: [u64; 255];
var b: [u8; 1];
fn main() -> u64 { b[0] = 255; let x = b[0]; return a[x]; }
@legacy;
