// expect: trap
// * by a power of two: 2 * 2^63 does not fit.
var g: [u64; 1];
fn v(i: u64) -> u64 { return g[i & 0]; }
fn main() -> u64 { g[0] = 0x2; let x = v(0); return x * 0x8000000000000000; }
@legacy;
