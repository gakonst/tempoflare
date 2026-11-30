// A word store past the end of a span: two words at q (a proven 64-byte
// span), the store to q + 32 is the second word; q + 40 reaches 8 bytes past
// the span and is rejected now that w_st (exec/word.tl) carries @span(d, 32).
// Expected: tl0c: error 65 line 17 (the store w_st(q + 40, 0, 1))
var two: [u8; 64];

@span(d, 32) @pre(i < 4) fn w_st(d: u64, i: u64, v: u64) -> u64 {
    store64(d + 8 * i, v);
    return 0;
}

@span(q, 64) fn st_two(q: u64) -> u64 {
    w_st(q, 0, 1);
    w_st(q + 32, 3, 1);
    return 0;
}
@span(q, 64) fn st_past(q: u64) -> u64 { return w_st(q + 40, 0, 1); }

fn main() -> u64 {
    return st_two(two) + st_past(two);
}
