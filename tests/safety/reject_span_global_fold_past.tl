// A constant-expression size folds to its value and no more: 16 * (N + M)
// + 8 is 1080 bytes, so the word at 1080 is past it.
// tl0c: error 65 line 20.
const N = 64;
const M = 3;
var g_hdr: u64;

@span(return, n) fn t_map(n: u64) -> u64 {
    return mmap(n);
}

fn init() -> u64 {
    g_hdr = t_map(16 * (N + M) + 8);
    return 0;
}

fn main() -> u64 {
    init();
    if g_hdr == 0 { return 0; }
    return load64(g_hdr + 1080) & 0;
}
