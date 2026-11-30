// Taint rule 5 per span global (tl0c/safety.tl sf_pv_taint): g is
// unsound (gset stores keep's result while tset, @trusted, passes gset a
// pointer with no span), h is sound (hset's only caller proves its span).
// Only g's users are marked: gload's g + 9 keeps its jb trap, hload's
// h + 9 is proven. Runs: exit 42.
var buf: [u8; 64];
var buf2: [u8; 64];
var g: u64;
var h: u64;
@total @span(p, 64, return, 64) fn keep(p: u64) -> u64 {
    return p;
}

@total @span(p, 64) fn gset(p: u64) -> u64 {
    g = keep(p);
    return 0;
}

@total @span(p, 64) fn hset(p: u64) -> u64 {
    h = keep(p);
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

@total fn hload() -> u64 {
    if h == 0 {
        return 0;
    }
    return load8(h + 9);
}

fn main() -> u64 {
    tset(bufaddr(buf));
    hset(bufaddr(buf2));
    return (gload() ^ hload()) ^ 42;
}
