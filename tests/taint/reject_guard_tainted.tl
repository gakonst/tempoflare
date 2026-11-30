// tl0c: error 210 line 19.
// A guard against another tainted value is no bound: n <= m with m read
// from input too leaves n's range open, and n sizes the
// allocation.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn main() -> u64 {
    let n = rd_len();
    let m = rd_len();
    if n > m {
        return 1;
    }
    let p = t_alloc(n);
    return p & 1;
}
