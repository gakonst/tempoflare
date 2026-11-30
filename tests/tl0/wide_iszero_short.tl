// expect: error error 65 line 6
// viszero(a, n) needs n bytes at a in a proven region, like load64's 8
// (safety.tl sf_vop): a 32-byte span does not prove 64, so the call is a
// raw access in a checked function (65) and no wide load is emitted.
@span(a, 32) fn f(a: u64) -> u64 {
    return viszero(a, 64);
}

@trusted("test: a 64-byte arena buffer") fn main() -> u64 {
    return f(arena_alloc(64));
}
