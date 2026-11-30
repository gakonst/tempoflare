// A size that is not from input goes anywhere, as before: no source is
// named in the allocation's size, so it is not a taint
// site (only the @untrusted reader's own result would be one).
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn t_twice(x: u64) -> u64 {
    return (x & 1023) + 8;
}

fn main() -> u64 {
    let n = argc();
    if t_alloc(t_twice(n)) == 0 {
        return 1;
    }
    let k = rd_len();
    if k > 4 {
        return 0;
    }
    return 0;
}
