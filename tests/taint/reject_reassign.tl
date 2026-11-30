// tl0c: error 210 line 22.
// A local's taint is joined over all its assignments, in any order: b
// takes a, and a is assigned from input only further down the text (in a
// loop, so b can see it), so the joins run to a fixed point.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn main() -> u64 {
    let a = 0;
    let b = 0;
    let i = 0;
    while i < 2 fuel 2 {
        b = a;
        a = rd_len();
        i = i + 1;
    }
    return t_alloc(b) & 1;
}
