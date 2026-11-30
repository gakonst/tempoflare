// A span global's K bytes, read one past: tl0c: error 65 line 21.
const GB = 4096;
var g_buf: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

fn init() -> u64 {
    g_buf = t_mmap(GB);
    return 0;
}

fn main() -> u64 {
    init();
    if g_buf == 0 {
        return 0;
    }
    let a = load8(g_buf + 4095);
    // One past the mapping.
    return a + load8(g_buf + 4096);
}
