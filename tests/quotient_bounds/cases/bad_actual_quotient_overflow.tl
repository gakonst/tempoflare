// At x=max the quotient is H-1; (H-1)*(H+2) > max.
ledger bad_actual_quotient_overflow;
const C: u256 = 340282366920938463463374607431768211456;
state result: u256;
op multiply(x: u256) {
    let q = x / C;
    result = q * (C + 2);
}
