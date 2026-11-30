// pv_taint_global.tl with gset's caller proving its @span(p, 64): no
// assignment of the span global g rests on a marked function's facts, so
// gload's g + 9 is proven with no jb trap (tl0c/safety.tl sf_pv_taint,
// rule 5), though give8, marked by tcall's call (rule 1), gives results a
// region (tcall returns none, so its callers are not marked, rule 4).
// Runs: exit 42.
var buf: [u8; 64];
var buf2: [u8; 64];
var g: u64;

@total @span(p, 64, return, 64) fn keep(p: u64) -> u64 {
    return p;
}

@total @span(p, 64) fn gset(p: u64) -> u64 {
    g = keep(p);
    return 0;
}

@total fn gload() -> u64 {
    if g == 0 {
        return 0;
    }
    return load8(g + 9);
}

@total @span(p, 16, return, 8) fn give8(p: u64) -> u64 {
    store8(p + 15, 7);
    return p;
}

@trusted("test: a pointer with no span") fn tcall(a: u64) -> u64 {
    give8(a);
    return 0;
}

fn main() -> u64 {
    let q = bufaddr(buf);
    gset(q);
    tcall(bufaddr(buf2));
    return gload() ^ 42;
}
