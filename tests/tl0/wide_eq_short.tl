// expect: error error 65 line 6
// veq(a, b, n) needs n bytes at both addresses: b's 16-byte span does not
// prove 32 (safety.tl sf_vop checks each address argument).
@span(a, 32, b, 16) fn f(a: u64, b: u64) -> u64 {
    // b holds only 16 bytes
    return veq(a, b, 32);
}

@trusted("test: a 64-byte arena buffer") fn main() -> u64 {
    let p = arena_alloc(64);
    return f(p, p);
}
