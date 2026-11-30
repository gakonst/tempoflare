// tl0c: error 210 line 19.
// A @span pair's length is excluded from the sink parameters, not the
// function's other parameters: t_mk's c sizes an allocation unbounded.
@untrusted fn rd_len() -> u64 {
    return argc();
}

var t_buf: [u8; 64];

@span(p, n) @trusted("test: the arena") fn t_mk(c: u64, p: u64, n: u64) -> u64 {
    if n > 64 {
        return 0;
    }
    return arena_alloc(c);
}

fn main() -> u64 {
    let c = rd_len();
    return t_mk(c, bufaddr(t_buf), 8) & 1;
}
