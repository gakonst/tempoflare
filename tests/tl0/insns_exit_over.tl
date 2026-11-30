// expect: error error 136
// A continue goes around: every trip of cont can take it (heavy, then the
// head's condition), so the longest path is 16 such trips, single-stepped
// at 8,565 instructions; a budget of 8,000 is under it, so 136. Counting
// only the paths that reach the body's end (here none: it always leaves)
// would wrongly accept it.
@total fn heavy(x: u64) -> u64 {
    let i = 0;
    let s = x;
    while i < 64 fuel 64 {
        i = i + 1;
        s = wadd(s, i * 3);
    }
    return s;
}

@insns(8000)
fn cont(k: u64) -> u64 {
    let z: u64 = 0;
    let p = 0;
    let s = z;
    while p < 16 fuel 16 {
        p = p + 1;
        if ((k >> p) & 1) == 1 {
            s = wadd(s, heavy(p));
            continue;
        }
        return wadd(s, 7);
    }
    return s;
}

fn main() -> u64 {
    return cont(131070) & 255;
}
