// tl0c: error 112 line 10. A block number narrowed to 32 bits (a mask of the
// low bits) passed where the full number goes.
unit BlockNum;
fn fetch(n: BlockNum) -> u64 {
    let x: u64 = n;
    return x;
}
fn main() -> u64 {
    let bn: BlockNum = 4294967297;
    return fetch(bn & 4294967295);
}
@legacy;
