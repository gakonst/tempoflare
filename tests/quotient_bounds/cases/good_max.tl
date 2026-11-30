// Exact floor bound, with no input-domain guard.
ledger good_max;
const C: u256 = 115792089237316195423570985008687907853269984665640564039457584007913129639935;
state result: u256;
invariant bound: result <= 1;
op divide(x: u256) {
    result = x / C;
}
