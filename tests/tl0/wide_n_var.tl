// expect: error error 65 line 6
// The wide forms take their byte count as a number or const in 16..256:
// a variable n proves no width, so the checker reports the call as a raw
// access (safety.tl sf_vop, 65) before gen.tl's t0_vop would (39).
@span(a, 64) @pre(n <= 64) fn f(a: u64, n: u64) -> u64 {
    return viszero(a, n);
}

@trusted("test: a 64-byte arena buffer") fn main() -> u64 {
    return f(arena_alloc(64), 32);
}
