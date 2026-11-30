// tl0c: error 196 line 12.
// strict: an allocation even on a path that never returns: 196.
var big: u64;

fn fail(code: u64) -> u64 {
    exit(code);
    return 0;
}

@zero_alloc(strict) fn hot(n: u64) -> u64 {
    if n > 16 {
        big = arena_alloc(64);
        fail(4);
    }
    return n;
}

fn main() -> u64 {
    return hot(1) - 1;
}
@legacy;
