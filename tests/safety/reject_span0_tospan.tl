// An unguarded @span0 passed to a @span: p may be 0, which has no bytes,
// and a @span0 gives no requirement to infer.
// Expected: tl0c: error 65 line 9
@total @span(p, 16) fn last(p: u64) -> u64 {
    return load8(p + 15);
}

@total @span0(p, 16) fn fwd(p: u64) -> u64 {
    return last(p);
}

fn main() -> u64 { return fwd(0) & 1; }
