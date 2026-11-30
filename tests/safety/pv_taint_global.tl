// Taint (tl0c/safety.tl sf_pv_taint), rule 5: tset (@trusted) passes
// gset a pointer with no span, so gset's region facts rest on nothing,
// and so may the region of keep's result it stores in the span global g
// (region.tl rg_gspans). Every function that used g's span is then
// marked: gload's g + 9 keeps its jb trap. pv_taint_global_free.tl: g's
// span holds when nothing marked assigns it. Runs: exit 42.
var buf: [u8; 64];
var g: u64;

@total @span(p, 64, return, 64) fn keep(p: u64) -> u64 {
    return p;
}

@total @span(p, 64) fn gset(p: u64) -> u64 {
    g = keep(p);
    return 0;
}

@trusted("test: a pointer with no span") fn tset(a: u64) -> u64 {
    return gset(a);
}

@total fn gload() -> u64 {
    if g == 0 {
        return 0;
    }
    return load8(g + 9);
}

fn main() -> u64 {
    tset(bufaddr(buf));
    return gload() ^ 42;
}
