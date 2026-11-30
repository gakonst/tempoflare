// Exact floor bound, with no input-domain guard.
ledger good_local_constant;
const C: u256 = 340282366920938463463374607431768211456;
state result: u256;
invariant bound: result <= 340282366920938463463374607431768211455;
op divide(x: u256) {
    let divisor = C;
    result = x / divisor;
}
