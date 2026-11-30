ledger bad_computed_zero;
const C: u256 = 340282366920938463463374607431768211456;
state result: u256;
op divide(x: u256) { result = x / (C - C); }
