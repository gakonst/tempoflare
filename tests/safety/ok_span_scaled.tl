// Scaled spans (@span(p, n * 8)): a global array of 8n bytes, a constant
// times a const, and a scaled span parameter passed on with the same n
// all prove the 8n bytes a word accessor reads.
const W = 8;
var buf: [u8; 64];

@trusted("raw word load; @pre keeps i inside the span") @span(p, n * W) @pre(i < n) fn rd(p: u64, n: u64, i: u64) -> u64 {
    return load64(p + i * 8);
}

@span(q, m * 8) fn first(q: u64, m: u64) -> u64 {
    if m == 0 { return 0; }
    return rd(q, m, 0);
}

fn main() -> u64 { return (rd(buf, 8, 7) ^ first(buf, 8)) & 1; }
