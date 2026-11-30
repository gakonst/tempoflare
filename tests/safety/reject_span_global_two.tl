// A global assigned two sizes or an unknown value is no span global: tl0c: error 65 line 22.
var g_a: u64;
var g_b: u64;

@trusted("mmap halts when the mapping fails, and maps at least n bytes") @span(return, n) fn t_mmap(n: u64) -> u64 {
    return mmap(n);
}

fn init(n: u64) -> u64 {
    g_a = t_mmap(4096);
    g_a = t_mmap(16);
    g_b = t_mmap(4096);
    g_b = n;
    return 0;
}

fn main() -> u64 {
    init(0);
    if g_a == 0 || g_b == 0 {
        return 0;
    }
    let x = load8(g_a + 15);
    return x + load8(g_a + 100) + load8(g_b + 1);
}
