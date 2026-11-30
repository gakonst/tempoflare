// A call that may store the global puts it back to its range, so the
// guard's fact is gone: tl0c: error 65 line 22.
var g_buf: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

fn init() -> u64 {
    g_buf = t_mmap(4096);
    return 0;
}

fn drop() -> u64 {
    g_buf = 0;
    return 0;
}

fn main() -> u64 {
    init();
    if g_buf == 0 { return 0; }
    drop(); return load8(g_buf);
}
