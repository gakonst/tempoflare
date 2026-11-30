// A span argument whose length is not the global's cap (g_cap + 1, or
// another global) is not proven: tl0c: error 65 line 34.
var g_ready: u64;
var g_cap: u64;
var g_oth: u64;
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
    g_oth = 32;
    return 0;
}

@span(tab, cap * 8) fn first(tab: u64, cap: u64) -> u64 {
    if cap == 0 {
        return 0;
    }
    return load64(tab);
}

fn get() -> u64 {
    if g_tab == 0 {
        return 0;
    }
    return first(g_tab, g_oth);
}

fn main() -> u64 {
    init();
    return get();
}
