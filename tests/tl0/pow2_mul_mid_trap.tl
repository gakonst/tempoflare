// expect: trap
// * by a power of two: 2^44 * 2^20 does not fit.
var g: [u64; 1];
fn v(i: u64) -> u64 { return g[i & 0]; }
fn main() -> u64 { g[0] = 0x100000000000; let x = v(0); return 0x100000 * x; }
@legacy;
