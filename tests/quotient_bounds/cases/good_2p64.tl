// Exact floor bound, with no input-domain guard.
ledger good_2p64;
const C: u256 = 18446744073709551616;
state result: u256;
invariant bound: result <= 6277101735386680763835789423207666416102355444464034512895;
op divide(x: u256) {
    result = x / C;
}
