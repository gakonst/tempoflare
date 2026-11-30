// Below the proven lower bound: after 'sp >= 2' top = stk + 32 * sp is
// only known to be 64 bytes into the span, so top - 96 can fall below stk.
// Expected: tl0c: error 65 line 13 (the -; its load64 at line 14 is a raw site)
const STKB = 32800;
var stk0: [u8; 32800];

@total @span(stk, n) fn pop3(stk: u64, n: u64, sp: u64) -> u64 {
    if n < STKB || sp < 2 || sp > 1024 {
        return 0;
    }
    let top = stk + 32 * sp;
    let a = top - 32;
    let c = top - 96;
    return load64(a) ^ load64(c);
}

fn main() -> u64 {
    return pop3(stk0, STKB, 3) & 1;
}
