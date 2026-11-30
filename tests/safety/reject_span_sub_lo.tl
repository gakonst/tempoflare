// A span offset's lower bound drops by the most a subtrahend can be: after top - c (c up to 64) another - 8 can fall below the base.
// tl0c: error 65 line 10
const STKB = 32800;
var stk0: [u8; 32800];
var g0: [u8; 256];
@total @span(stk, n) fn f(stk: u64, n: u64, sp: u64, x: u64, c: u64) -> u64 {
    if n < STKB || sp < 2 || sp > 1024 || c < 8 || c > 64 { return 0; }
    let top = stk + 32 * sp;
    let a = top - c;
    let b = a - 8;
    return load64(b);
}
fn main() -> u64 { return f(stk0, STKB, 2, 64, 8) & 1; }
