// tl0c: error 210 line 35.
// Taint through a function's result (t_len returns its argument with its
// low bit set, t_pick its second argument),
// a scalar global one function assigns and another reads, and a sink
// parameter two calls deep (t_buf passes n to t_alloc).
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

var t_kept: u64;

fn t_len(x: u64) -> u64 {
    return x | 1;
}

fn t_keep() -> u64 {
    t_kept = t_len(rd_len());
    return 0;
}

fn t_pick(a: u64, b: u64) -> u64 {
    return b;
}

fn t_buf(n: u64) -> u64 {
    return t_alloc(n);
}

fn main() -> u64 {
    t_keep();
    let p = t_buf(t_pick(0, t_kept));
    return p & 1;
}
