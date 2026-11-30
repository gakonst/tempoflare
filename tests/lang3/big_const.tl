// lang3: multiplication by a constant past 2^64 (a MulV with a constant
// factor) and division by a zero constant name.
ledger big;

const BIG: u256 = 340282366920938463463374607431768211456;
const ZERO: u256 = 0;

state s: u256;

op scale(x: u64) {
    s = x * BIG;
}

op scale_bad(x: u256) {
    require x <= 340282366920938463463374607431768211456 else TooBig;
    s = x * BIG;
}
