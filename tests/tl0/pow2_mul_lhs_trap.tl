// expect: trap
// * by a power of two: lhs: 8 * 2^61 does not fit.
var g: [u64; 1];
fn v(i: u64) -> u64 { return g[i & 0]; }
fn main() -> u64 { g[0] = 0x2000000000000000; let x = v(0); return 8 * x; }
@legacy;
