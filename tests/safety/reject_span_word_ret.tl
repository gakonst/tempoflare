// A getter's scale is kept, not raised: words(n) has 4n bytes, so its
// result is short for a reader of 8n bytes; and i <= n (not i < n) is one
// word past the end of a scaled span.
// Expected: tl0c: error 65 (the load in rd2, line 16, and the call
// rd(q, m, g), line 26)
var buf: [u8; 64];
var g: u64;

@span(p, n * 8) fn rd(p: u64, n: u64, i: u64) -> u64 {
    if i >= n { return 0; }
    return load64(p + i * 8);
}

@span(p, n * 8) fn rd2(p: u64, n: u64, i: u64) -> u64 {
    if i > n { return 0; }
    return load64(p + i * 8);
}

@trusted("arena_alloc halts when the arena is full") @span(return, n * 4) fn words(n: u64) -> u64 {
    return arena_alloc(n * 4);
}

fn main() -> u64 {
    let m = 8;
    let q = words(m);
    return (rd(q, m, g) ^ rd2(buf, 7, g)) & 1;
}
