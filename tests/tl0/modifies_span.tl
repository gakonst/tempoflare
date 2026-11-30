// @modifies of span parameters (tl0c/ensures.tl): peek only reads its
// span, so main keeps the word it stored across the call and indexes
// lut with it.
// expect: exit 5
var mem: [u8; 8];
var lut: [u64; 4];

@span(p, n)
@modifies()
fn peek(p: u64, n: u64) -> u64 {
    return load64(p) & 7;
}

fn main() -> u64 {
    let b = bufaddr(mem);
    store64(b, 2);
    lut[2] = 5;
    let v = peek(b, 8);
    return lut[load64(b)] + (v & 1);
}
