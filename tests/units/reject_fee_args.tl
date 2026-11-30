// tl0c: error 112 line 20. The fee refund called with the token and the
// amount swapped: both are addresses (u64), so only their units tell them
// apart. Shape of src-tl/node/handler.tl's hd_fee_post and hd_rw_fee.
unit AmountW;
unit PriceW;
unit Addr20;
unit Gas;
var credited: u64;
fn hd_rw_fee(tok: Addr20, holder20: Addr20, amount: AmountW, add: u64) -> u64 {
    credited = credited + add;
    return 0;
}
fn hd_spend(d: AmountW, gas: Gas, price: PriceW) -> u64 {
    return 0;
}
fn hd_fee_post(refund: AmountW, tok: Addr20, payer: Addr20, price: PriceW) -> u64 {
    hd_spend(refund, 21000, price);
    hd_rw_fee(tok, payer, refund, 1);
    // a second refund path with the arguments in the wrong order
    return hd_rw_fee(refund, payer, tok, 1);
}
fn main() -> u64 {
    return hd_fee_post(64, 128, 192, 256);
}
@legacy;
