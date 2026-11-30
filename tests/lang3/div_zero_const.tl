// lang3: a zero constant divisor is a division_by_zero diagnostic.
ledger big;

const ZERO: u256 = 0;

state s: u256;

op f(x: u256) {
    s = x / ZERO;
}
