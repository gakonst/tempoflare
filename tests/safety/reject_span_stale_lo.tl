// A call's result form takes no lower bound from its last argument: r = h(stk, top); r - 64 is unproven.
// tl0c: error 65 line 11
const STKB = 32800;
var stk0: [u8; 32800];
var g0: [u8; 256];
@total @span(p, 256) fn h(p: u64, t: u64) -> u64 { return p; }
@total @span(stk, n) fn f(stk: u64, n: u64, sp: u64, x: u64, c: u64) -> u64 {
    if n < STKB || sp < 2 || sp > 1024 { return 0; }
    let top = stk + 32 * sp;
    let r = h(stk, top);
    let a = r - 64;
    return load64(a);
}
fn main() -> u64 { return f(stk0, STKB, 2, 64, 8) & 1; }
