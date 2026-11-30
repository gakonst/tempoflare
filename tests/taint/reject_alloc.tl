// tl0c: error 210 line 17.
// A length read from input (an @untrusted reader's result) sized an
// allocation with no guard: t_alloc's n reaches arena_alloc unbounded, so n
// is its sink parameter, and the call passes it a tainted value whose
// proven bound is the full 2^64 range: 210 at the call.
@untrusted fn rd_len() -> u64 {
    return argc();
}

@trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

fn main() -> u64 {
    let n = rd_len();
    let m = (n) | 0;
    let p = t_alloc(m);
    return p & 1;
}
