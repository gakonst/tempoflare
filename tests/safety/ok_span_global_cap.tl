// Runtime-sized span globals (tl0c/region.tl rg_gcap_ok): g_tab is 0 or
// 8 * g_cap mapped bytes, where g_cap is fixed by the @once initializer
// before g_tab is assigned, so where g_tab is known nonzero an index
// below g_cap is in bounds, in this function and through a callee's
// @span(tab, cap * 8).
// Runs: exit 0.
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

// Huge pages where the kernel has them: keeps the mapping.
@trusted("madvise MADV_HUGEPAGE: a hint, the range stays mapped") fn hint() -> u64 {
    syscall6(28, g_tab, 8 * g_cap, 14, 0, 0, 0);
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
