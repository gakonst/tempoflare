// expect: trap
// * by a power of two: 2^63 * 2 does not fit (add rax, rax; jc).
var g: [u64; 1];
fn v(i: u64) -> u64 { return g[i & 0]; }
fn main() -> u64 { g[0] = 0x8000000000000000; let x = v(0); return 2 * x; }
@legacy;
