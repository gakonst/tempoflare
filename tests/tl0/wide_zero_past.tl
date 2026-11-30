// expect: error error 65 line 6
// vzero(d, n) at d + 1 inside a 32-byte span reaches one byte past it: the
// region does not prove d + 1 .. d + 33 (safety.tl sf_vop), so it is a raw
// access (65).
@span(d, 32) fn f(d: u64) -> u64 {
    vzero(d + 1, 32);
    return 0;
}

@trusted("test: a 64-byte arena buffer") fn main() -> u64 {
    return f(arena_alloc(64));
}
