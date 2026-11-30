// tl0c: error 210 line 16.
// One past 2^32 is past the bound.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn main() -> u64 {
    let n = rd_len();
    if n > 4294967297 {
        return 0;
    }
    return t_alloc(n) & 1;
}
