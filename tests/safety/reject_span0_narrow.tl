// A @span0 of 8 passed on to a @span0 of 16: the pass-through needs at
// least as many bytes.
// Expected: tl0c: error 65 line 13
@total @span0(p, 16) fn last(p: u64) -> u64 {
    if p == 0 {
        return 0;
    }
    return load8(p + 15);
}

var buf: [u8; 8];
@total @span0(p, 8) fn fwd(p: u64) -> u64 {
    return last(p);
}

fn main() -> u64 { return fwd(buf) & 1; }
