// top - c - x: the second subtraction is bounded by what the first left, not by the span's own lower bound.
// tl0c: error 65 line 9
const STKB = 32800;
var stk0: [u8; 32800];
var g0: [u8; 256];
@total @span(stk, n) fn f(stk: u64, n: u64, sp: u64, x: u64, c: u64) -> u64 {
    if n < STKB || sp < 2 || sp > 1024 || c > 64 || x > 64 { return 0; }
    let top = stk + 32 * sp;
    let a = top - c - x;
    return load64(a);
}
fn main() -> u64 { return f(stk0, STKB, 2, 64, 8) & 1; }
