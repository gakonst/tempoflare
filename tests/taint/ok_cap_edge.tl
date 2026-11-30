// A size proven at most 2^32 exactly passes (the bound is inclusive).
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn main() -> u64 {
    let n = rd_len();
    if n > 4294967296 {
        return 0;
    }
    if t_alloc(n) == 0 {
        return 1;
    }
    return 0;
}
