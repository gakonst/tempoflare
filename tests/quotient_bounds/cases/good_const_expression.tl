// Exact floor bound, with no input-domain guard.
ledger good_const_expression;
const C: u256 = 36893488147419103232;
state result: u256;
invariant bound: result <= 6277101735386680763835789423207666416102355444464034512895;
op divide(x: u256) {
    result = x / (C - 18446744073709551616);
}
