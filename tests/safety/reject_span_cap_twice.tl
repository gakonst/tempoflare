// The cap changes after the global is mapped (a second assignment), so
// g_tab has no span: tl0c: error 65 line 28.
var g_ready: u64;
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
    g_cap = 16;
    g_tab = t_mmap(8 * g_cap);
    return 0;
}

fn grow() -> u64 {
    g_cap = 32;
    return 0;
}

@pre(h < 16) fn get(h: u64) -> u64 {
    if g_tab == 0 || h >= g_cap { return 0; }
    return load64(g_tab + 8 * h);
}

fn main() -> u64 {
    init();
    grow();
    return get(3);
}
