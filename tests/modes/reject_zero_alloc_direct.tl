// tl0c: error 196 line 5.
// An allocation in a @zero_alloc function: 196.
@zero_alloc fn hot(n: u64) -> u64 {
    let p = 0;
    p = arena_alloc(n);
    return p;
}

fn main() -> u64 {
    hot(8);
    return 0;
}
@legacy;
