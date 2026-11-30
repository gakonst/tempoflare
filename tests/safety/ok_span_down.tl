// A span offset carries a lower bound as well as an upper one: top =
// stk + 32 * sp after 'sp >= 2' is at least 64 bytes into the span, so
// top - 32 and top - 64 cannot underflow and stay inside it (EVM stack
// operands read below the stack top). pop2 has a length parameter
// (RG_SPAN), pop2c and back a constant one (RG_AVAIL).
// Expected: builds and checks clean. Runs: exit 0.
const STKB = 32800;
var stk0: [u8; 32800];

@total @span(stk, n) fn pop2(stk: u64, n: u64, sp: u64) -> u64 {
    if n < STKB || sp < 2 || sp > 1024 {
        return 0;
    }
    let top = stk + 32 * sp;
    let a = top - 32;
    let b = top - 64;
    store64(b, load64(a) ^ 1);
    return load64(b);
}

@total @span(stk, 32800) fn pop2c(stk: u64, sp: u64) -> u64 {
    if sp < 2 || sp > 1024 {
        return 0;
    }
    let top = stk + 32 * sp;
    let a = top - 32;
    let b = top - 64;
    store64(b, load64(a) ^ 1);
    return load64(b);
}

@total @span(p0, 64) fn back(p0: u64, i: u64) -> u64 {
    if i < 1 || i > 4 {
        return 0;
    }
    let q = p0 + 8 * i;
    let p = q - 8;
    return load64(p);
}

fn main() -> u64 {
    return (pop2(stk0, STKB, 2) ^ pop2c(stk0, 2) ^ 1 ^ back(stk0, 1)) & 1;
}
