// @pre: a slot helper states its precondition once; its body is proven
// under it, and each caller proves it at the call.
// Runs: exit 0.
const SLOTS = 4;
var skf: [u64; 32];
@total @pre(a < SLOTS && k < 8) fn get(a: u64, k: u64) -> u64 { return skf[a * 8 + k]; }
@total fn sum() -> u64 {
    let a = 0;
    let s = 0;
    while a < SLOTS fuel SLOTS {
        s = wadd(s, get(a, 7));
        a = a + 1;
    }
    return s;
}
fn main() -> u64 { return sum(); }
@legacy;
