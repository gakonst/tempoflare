// The validator's network block path (drivers/sx_validator.tl): the block
// from the resolver is a span (b, n), and sb_parse / vd_block_epoch take
// @span(b, n). A block length past the slot it lies in (val_glue's
// vt_rawb(s, vt_len[s]) with a stale length, or a resolver record read
// with another record's length) is rejected.
// Expected: tl0c: error 65 line 23 (the call block_epoch(slot, 300))
var slot: [u8; 256];

@span(b, n) fn block_epoch(b: u64, n: u64) -> u64 {
    if n < 2 {
        return 0;
    }
    return load8(b + 1);
}

@span(b, n) fn parse(b: u64, n: u64) -> u64 {
    return block_epoch(b, n);
}

fn main() -> u64 {
    let a = parse(slot, 256);
    let m = 300;
    return a + block_epoch(slot, m);
}
