// expect: trap
// * by a power of two: rhs: 2^61 * 8 does not fit (mov rcx; shr rcx; jnz).
var g: [u64; 1];
fn v(i: u64) -> u64 { return g[i & 0]; }
fn main() -> u64 { g[0] = 0x2000000000000000; let x = v(0); return x * 8; }
@legacy;
