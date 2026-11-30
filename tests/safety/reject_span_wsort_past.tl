// A word sort whose span is n words: sx_sort and sx_rsort's shape
// (exec/state.tl), @span(p, n * 8). A caller holding 64 bytes (8 words) that
// passes 64 as the word count would have it sort 448 bytes past the array.
// Expected: tl0c: error 65 line 18 (the call wsort(buf, 64))
var buf: [u8; 64];

@trusted("sorts the n words of the 8n-byte span p in place") @span(p, n * 8) fn wsort(p: u64, n: u64) -> u64 {
    let i = 0;
    while i + 1 < n fuel 1048576 {
        if load64(p + 8 * i) > load64(p + 8 * i + 8) { store64(p + 8 * i, 0); }
        i = i + 1;
    }
    return 0;
}

fn main() -> u64 {
    wsort(buf, 8);
    return wsort(buf, 64);
}
