ledger bad_const_zero;
const ZERO: u256 = 0;
state result: u256;
op divide(x: u256) { result = x / ZERO; }
