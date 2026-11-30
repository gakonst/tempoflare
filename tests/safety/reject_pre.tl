// @pre: a @total caller passes an unchecked slot.
// Expected: tl0c: error 72 line 8
var skf: [u64; 32];
@total @pre(a < 4) fn get(a: u64) -> u64 {
    return skf[a * 8];
}
@total fn f(x: u64) -> u64 {
    return get(x);
}
fn main() -> u64 { return f(1); }
@legacy;
