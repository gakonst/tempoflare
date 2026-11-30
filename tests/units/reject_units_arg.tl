// tl0c: error 112 line 9.
unit Gas;
unit BlockNum;
fn refund(g: Gas) -> Gas {
    return g / 5;
}
fn main() -> u64 {
    let n: BlockNum = 7;
    return refund(n);
}
@legacy;
