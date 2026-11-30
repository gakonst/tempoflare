// A declared span global stored a value with fewer bytes than declared:
// the 32-byte block is not the 64 bytes g_buf promises every reader.
// tl0c: error 65 line 13.
@span(64) var g_buf: u64;

@span(return, n) fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn init() -> u64 {
    let b = t_alloc(32);
    let c = b;
    g_buf = c;
    return 0;
}

fn main() -> u64 {
    init();
    if g_buf == 0 { return 0; }
    return load8(g_buf + 63) & 0;
}
