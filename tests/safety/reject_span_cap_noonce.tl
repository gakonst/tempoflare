// The cap is set outside an @once region (init can run twice, remapping
// with a new cap), so g_tab has no span: tl0c: error 65 line 18.
var g_cap: u64;
var g_tab: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

fn init(n: u64) -> u64 {
    g_cap = n;
    g_tab = t_mmap(8 * g_cap);
    return 0;
}

fn get(h: u64) -> u64 {
    if g_tab == 0 || h >= g_cap { return 0; }
    return load64(g_tab + 8 * h);
}

fn main() -> u64 {
    init(16);
    return get(3);
}
