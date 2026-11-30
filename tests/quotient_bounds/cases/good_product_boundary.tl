// floor(max/H) * (H+1) == max; both factors are fullword.
ledger good_product_boundary;
const C: u256 = 340282366920938463463374607431768211456;
state result: u256;
op multiply(x: u256) {
    let q = x / C;
    result = q * (C + 1);
}
