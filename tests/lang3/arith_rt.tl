// lang3: MulV and DivV at run time. Each require restates what the product
// or quotient must be, so with correct backends every op ends ok: a DST
// with no reverts validates the native code (and tlc run the interpreter).
// The checker proves it too: q * y for q = x / y is at most x and above
// x - y.
ledger arith;

state last_q: u256;
state last_r: u256;
state last_p: u256;

op divmod(x: u256, y0: u128) {
    let y = y0 + 1;
    let q = x / y;
    require q * y <= x else QuotientTooHigh;
    require x - q * y < y else QuotientTooLow;
    last_q = q;
    last_r = x - q * y;
}

op mulcheck(a: u64, b0: u128) {
    let b = b0 + 1;
    let p = a * b;
    require p / b == a else BadProduct;
    last_p = p;
}

op wide(a: u128, b: u128) {
    let p = a * b;
    let q = p / (b + 1);
    require q <= a else BadWide;
    last_p = p;
    last_q = q;
}

op ratio(a: u128, x: u256) {
    let r = x / (a + 1);
    require r <= x else BadRatio;
    require r * (a + 1) <= x else BadRatio2;
    last_q = r;
}
