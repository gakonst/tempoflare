// A span global read with no proof it is nonzero (it is 0 until init):
// tl0c: error 65 line 15.
var g_buf: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

fn init() -> u64 {
    g_buf = t_mmap(4096);
    return 0;
}

fn main() -> u64 {
    return load8(g_buf);
}
