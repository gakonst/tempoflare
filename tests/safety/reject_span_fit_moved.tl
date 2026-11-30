// A fit guard whose offset moved after it: o + n <= cap held for the old o,
// not for o + 1.
// Expected: tl0c: error 65 line 21 (the call sum8(p + o, n))
const SPAN_MAX = 140737488355328;

@total @span(p, n) fn sum8(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s;
}

@total @span(p, cap) fn tail(p: u64, cap: u64, o0: u64, n: u64) -> u64 {
    let o = o0;
    if o > cap || n > cap - o || o > 65536 { return 0; }
    o = o + 1;
    // o + n may now be cap + 1.
    return sum8(p + o, n);
}

fn main() -> u64 { return 0; }
