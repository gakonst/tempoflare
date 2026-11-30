// madvise(MADV_DONTFORK) names g_tab: a forked child loses the mapping,
// so g_tab has no span: tl0c: error 65 line 48.
var g_ready: u64;
var g_cfg: u64;
var g_cap: u64;
var g_tab: u64;
var g_buf: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

@once fn init() -> u64 {
    if g_ready == 1 {
        return 0;
    }
    g_ready = 1;
    if g_cfg == 0 {
        g_cfg = 64;
    }
    g_cap = g_cfg;
    g_tab = t_mmap(8 * g_cap);
    g_buf = t_mmap(g_cap);
    return 0;
}

// MADV_DONTFORK: a forked child would read unmapped memory.
@trusted("madvise MADV_DONTFORK: a child has no mapping") fn hint() -> u64 {
    syscall6(28, g_tab, 8 * g_cap, 10, 0, 0, 0);
    return 0;
}

@span(tab, cap * 8) fn probe(tab: u64, cap: u64, k: u64) -> u64 {
    let h = k;
    if h >= cap {
        return 0;
    }
    if load64(tab + h * 8) == 0 {
        return h;
    }
    return 0;
}

fn get(k: u64) -> u64 {
    if g_tab == 0 || g_buf == 0 {
        return 0;
    }
    let h = probe(g_tab, g_cap, k);
    if h < g_cap {
        store8(g_buf + h, 1);
        return load64(g_tab + 8 * h);
    }
    return 0;
}

fn main() -> u64 {
    init();
    hint();
    return get(5) | get(500);
}
