// The cap's assignment is inside a branch of the region, not a top-level
// statement before the mapping, so g_tab has no span: tl0c: error 65
// line 21.
var g_ready: u64;
var g_cfg: u64;
var g_cap: u64;
var g_tab: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

@once fn init() -> u64 {
    if g_ready == 1 {
        return 0;
    }
    g_ready = 1;
    if g_cfg != 0 {
        g_cap = g_cfg;
    }
    g_tab = t_mmap(8 * g_cap);
    return 0;
}

fn get(h: u64) -> u64 {
    if g_tab == 0 || h >= g_cap { return 0; }
    return load64(g_tab + 8 * h);
}

fn main() -> u64 {
    init();
    return get(3);
}
