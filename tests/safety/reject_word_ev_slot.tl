// An EVM stack operand outside the stack span: ev_arith (exec/evm.tl) takes
// ev_loop's stack span stk (EV_STKB bytes, cf_stk = stk + EV_SLO) and reads
// operand k as the slot stk + EV_SLO + (((cf_sp - 1 - k) & EV_SPM) << 5),
// which the height mask keeps inside the span. Without the mask the height
// wraps at cf_sp = 0 and the word load is rejected.
// Expected: tl0c: error 65 line 23 (the load w_ld(stk + EV_SLO + (wsub(cf_sp, 2) << 5), 0))
const EV_SLO = 544;
const EV_STKB = 66080;
const EV_SPM = 2047;
@range(2048) var cf_sp: u64;

@span(a, 32) @pre(i < 4) fn w_ld(a: u64, i: u64) -> u64 {
    return load64(a + 8 * i);
}

@span(stk, EV_STKB) fn ev_masked(stk: u64) -> u64 {
    let a = stk + EV_SLO + ((wsub(cf_sp, 1) & EV_SPM) << 5);
    return w_ld(a, 0);
}

@span(stk, EV_STKB) fn ev_unmasked(stk: u64) -> u64 {
    let b = stk + EV_SLO;
    return w_ld(b + (wsub(cf_sp, 2) << 5), 0);
}

var stack: [u8; 66080];

fn main() -> u64 {
    cf_sp = 2;
    return ev_masked(stack) + ev_unmasked(stack);
}
