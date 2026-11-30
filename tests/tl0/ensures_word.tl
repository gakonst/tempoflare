// @ensures with u64at(p, K) (tl0c/ensures.tl): split writes a word's low
// and high halves into its span, and main indexes small with the low one.
// expect: exit 9
var mem: [u8; 16];
var small: [u64; 256];

@span(out, 16)
@modifies(out)
@ensures(u64at(out, 0) <= 255 && u64at(out, 8) <= 72057594037927935)
fn split(out: u64, x: u64) -> u64 {
    store64(out, x & 255);
    store64(out + 8, x >> 8);
    return 0;
}

fn main() -> u64 {
    let b = bufaddr(mem);
    small[7] = 9;
    split(b, 1799);
    return small[load64(b)];
}
