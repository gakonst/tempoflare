// A length from input checked against a constant before it sizes an
// allocation: the guard bounds n, and n * 32 + 8 too.
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn main() -> u64 {
    let n = rd_len();
    if n > 4096 {
        return 1;
    }
    let p = t_alloc(n * 32 + 8);
    if p == 0 {
        return 1;
    }
    return 0;
}
