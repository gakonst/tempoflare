// A callee's @pre bounds its parameter, so the allocation in it is bounded
// and the parameter is no sink parameter; every caller proves the @pre
// (here with a guard, which is what bounds the input).
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

@pre(n <= 65536) @trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n + 8);
}

fn main() -> u64 {
    let n = rd_len();
    if n > 65536 {
        return 1;
    }
    if t_alloc(n) == 0 {
        return 1;
    }
    return 0;
}
