// Exact floor bound, with no input-domain guard.
ledger good_nonpower;
const C: u256 = 18446744073709551619;
state result: u256;
invariant bound: result <= 6277101735386680762814942322444851025878252318832115843045;
op divide(x: u256) {
    result = x / C;
}
