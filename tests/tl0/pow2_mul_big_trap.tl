// expect: trap
// * by a power of two: 2^24 * 2^40 does not fit (cmp rax, 2^24; jae).
var g: [u64; 1];
fn v(i: u64) -> u64 { return g[i & 0]; }
fn main() -> u64 { g[0] = 0x1000000; let x = v(0); return x * 0x10000000000; }
@legacy;
