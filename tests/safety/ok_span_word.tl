// Word spans checked, not trusted: under @span(p, n * 8) a word index i
// with i < n reads and writes inside the 8n bytes (p + i * 8 or
// p + 8 * i), and a getter's @span(return, n * 8) keeps its scale at the
// call, so its result passes on as an 8n-byte span. The index is a global
// (unknown), so only the span proves the sites.
var buf: [u8; 64];
var g: u64;

@span(p, n * 8) fn rd(p: u64, n: u64, i: u64) -> u64 {
    if i >= n { return 0; }
    return load64(p + i * 8);
}

@span(p, n * 8) fn wr(p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i < n { store64(p + 8 * i, v); }
    return 0;
}

@trusted("arena_alloc halts when the arena is full") @span(return, n * 8) fn words(n: u64) -> u64 {
    return arena_alloc(n * 8);
}

fn sum(m: u64) -> u64 {
    let q = words(m);
    wr(q, m, g, 7);
    return rd(q, m, g);
}

fn main() -> u64 { return (sum(4) ^ rd(buf, 8, g)) & 1; }
