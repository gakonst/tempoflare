// A nonzero value that is no buffer: 1 is neither 0 nor 16 bytes, so the
// call is unproven.
// Expected: tl0c: error 65 line 12
@total @span0(p, 16) fn first(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    return load8(p);
}

fn main() -> u64 {
    return first(1) & 1;
}
