// tl0c: error 196 line 13.
// A loop body that allocates and then fails is still a loop: its other
// passes return, so the relaxed check counts it: 196.
fn fail(code: u64) -> u64 {
    exit(code);
    return 0;
}

@zero_alloc fn hot(n: u64) -> u64 {
    let i = 0;
    let p = 0;
    while i < n fuel 16 {
        p = arena_alloc(8);
        i = i + 1;
    }
    return p;
}

fn main() -> u64 {
    return 0;
}
@legacy;
