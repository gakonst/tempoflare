// A @run function calling a checked sizing function that maps through an
// allocation wrapper (mm, as node/hex.tl's nd_mmap) on every message, with
// no first-use or high-water guard: run-phase allocation, 61 at the
// wrapper's mmap.
var buf: u64;

@trusted("mmap maps at least n bytes") @span(return, n) fn mm(n: u64) -> u64 {
    return mmap(n);
}

@total @span(return, n) fn grow(n: u64) -> u64 {
    return mm(n);
}

@run fn on_msg(n: u64) -> u64 {
    buf = grow(n);
    store8(buf, n & 255);
    return load8(buf);
}

fn main() -> u64 {
    return on_msg(42);
}
@legacy;
