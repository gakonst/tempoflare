// @modifies of span parameters (tl0c/ensures.tl): a list that names no
// @span parameter frames globals only. put's @modifies() says it stores no
// global; it hands its spans to cp, which has no @modifies and writes one
// of them, and that is not a 131. keep names its span out, so src is
// read-only: passing src to peek, which has no @modifies but writes no
// memory, only reads it.
// Runs: exit 7
var mem: [u8; 32];

@span(d, 8, s, 8)
fn cp(d: u64, s: u64) -> u64 {
    store64(d, load64(s));
    return 0;
}

@span(val32, 8, old32, 8)
@modifies()
fn put(val32: u64, old32: u64) -> u64 {
    return cp(old32, val32);
}

@span(p, 8)
fn peek(p: u64) -> u64 {
    return load64(p);
}

@span(out, 8, src, 8)
@modifies(out)
fn keep(out: u64, src: u64) -> u64 {
    store64(out, peek(src));
    return 0;
}

fn main() -> u64 {
    let b = bufaddr(mem);
    store64(b, 7);
    put(b, b + 8);
    keep(b + 16, b + 8);
    return load64(b + 16);
}
