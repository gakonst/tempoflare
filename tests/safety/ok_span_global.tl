// Span globals (tl0c/region.tl rg_gspans): a scalar global assigned only
// a @span(return, n) allocator called with a constant n or 0 is 0 or the base of K mapped
// bytes; where the guard proves it nonzero its bytes [g, g + K) are
// readable, and a call that cannot store it keeps the guard's fact.
// Runs: exit 0.
const GB = 4096;
var g_buf: u64;
var g_hdr: u64;
var g_alias: u64;
var g_x: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

fn init() -> u64 {
    g_buf = t_mmap(GB);
    g_hdr = t_mmap(256);
    g_alias = g_buf;
    return 0;
}

fn note() -> u64 {
    g_x = 1;
    return 0;
}

@pre(i < 4096) fn peek(i: u64) -> u64 {
    if g_buf == 0 {
        return 0;
    }
    note();
    return load8(g_buf + i);
}

fn hdr() -> u64 {
    if g_hdr == 0 || g_alias == 0 {
        return 0;
    }
    store8(g_hdr + 255, 7);
    return load8(g_hdr + 255) + load8(g_alias + 4095);
}

fn main() -> u64 {
    init();
    return (peek(10) + hdr()) & 0;
}
