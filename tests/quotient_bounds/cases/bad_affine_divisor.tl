// The evaluated divisor has constant term C but ALSO coefficient -y.
// At y=C-1 it is1, not C. Guard ensures division is genuinely defined.
ledger bad_affine_divisor;
const C: u256 = 340282366920938463463374607431768211456;
state result: u256;
invariant bound: result <= 340282366920938463463374607431768211455;
op divide(x: u256, y: u256) {
    require y < C else TooLarge;
    result = x / (C - y);
}
