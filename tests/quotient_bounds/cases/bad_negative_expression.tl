// The divisor expression underflows BEFORE division; do not treat its
// signed constant term as a positive word or erase the obligation.
ledger bad_negative_expression;
const C: u256 = 340282366920938463463374607431768211456;
state result: u256;
op divide(x: u256) { result = x / (C - (C + 1)); }
