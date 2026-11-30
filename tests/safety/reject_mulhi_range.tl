// The same fold, but top claims @range(2^32 - 1): mulhi(a, 2^32 + 977) of
// a large a is 2^32 + 976, past the claim, so the store is unproven.
// Expected: tl0c: error 71 line 7
@range(4294967295) var top: u64;
@total fn fold(a: u64) -> u64 {
    let h = mulhi(a, 4294968273);
    top = h;
    return h;
}
fn main() -> u64 {
    return fold(18446744073709551615) - 4294968272;
}
@legacy;
