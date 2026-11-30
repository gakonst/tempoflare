// A span offset's upper bound drops only by the least a subtrahend can be: top - c keeps hi(top) - 8, not hi(top) - 64.
// tl0c: error 65 line 10
const STKB = 32800;
var stk0: [u8; 32800];
var g0: [u8; 256];
@total @span(stk, n) fn f(stk: u64, n: u64, sp: u64, x: u64, c: u64) -> u64 {
    if n < 32720 || sp < 2 || sp > 1024 || c < 8 || c > 64 { return 0; }
    let top = stk + 32 * sp;
    let a = top - c;
    return load64(a);
}
fn main() -> u64 { return f(stk0, STKB, 2, 64, 8) & 1; }
