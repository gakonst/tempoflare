// tl0c: error 210 line 19.
// Each factor is guarded (n < 2^20, k < 2^20) but against constants too
// large for their product: 2^40 is past 2^32, the most a size may be
// proven at.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn main() -> u64 {
    let n = rd_len();
    let k = rd_len();
    if n >= 1048576 || k >= 1048576 {
        return 1;
    }
    let p = t_alloc(n * k);
    return p & 1;
}
