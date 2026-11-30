// tl0c: error 210 line 9.
// The size of arena_reserve from input.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_res() -> u64 {
    let n = rd_len();
    return arena_reserve(n);
}

fn main() -> u64 {
    return t_res() & 1;
}
