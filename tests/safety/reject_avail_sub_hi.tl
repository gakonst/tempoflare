// An avail form after t - c gains at most lo(c) bytes left, so a load 56 past it can run off a 256-byte region.
// tl0c: error 65 line 10
const STKB = 32800;
var stk0: [u8; 32800];
var g0: [u8; 256];
@total @span(g, 256) fn f(g: u64, n: u64, off: u64, x: u64, c: u64) -> u64 {
    if off < 64 || off > 248 || c < 8 || c > 64 { return 0; }
    let t = g + off;
    let a = t - c;
    let b = a + 56;
    return load64(b);
}
fn main() -> u64 { return f(g0, STKB, 64, 64, 8) & 1; }
