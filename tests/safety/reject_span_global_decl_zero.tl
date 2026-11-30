// A declared span global read where the prover does not know it nonzero:
// it is 0 until init.
// tl0c: error 65 line 16.
@span(64) var g_buf: u64;

@span(return, n) fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn init() -> u64 {
    g_buf = t_alloc(64);
    return 0;
}

fn main() -> u64 {
    return load8(g_buf + 63) & 0;
}
