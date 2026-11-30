// A word sort whose span is its byte length: sx_rsort's shape
// (exec/state.tl), which sorts the nb/8 words of the nb-byte span p. A
// caller holding 64 bytes that passes 8 * 64 (its old word-count reading
// of the length) would have it sort 448 bytes past the array.
// Expected: tl0c: error 65 line 19 (the call rsort(buf, 512))
var buf: [u8; 64];

@trusted("sorts the nb/8 words of the nb-byte span p in place") @span(p, nb) fn rsort(p: u64, nb: u64) -> u64 {
    let o = 0;
    while o + 16 <= nb fuel 1048576 {
        if load64(p + o) > load64(p + o + 8) { store64(p + o, 0); }
        o = o + 8;
    }
    return 0;
}

fn main() -> u64 {
    rsort(buf, 64);
    return rsort(buf, 512);
}
