// A fit guard in bytes for a callee whose span is in words: o + n <= cap
// leaves n bytes at p + o, an eighth of the n * 8 the callee reads.
// Expected: tl0c: error 65 line 18 (the call sum64(p + o, n))
const SPAN_MAX = 17592186044416;

@total @span(p, n * 8) fn sum64(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s ^ load64(p + i * 8);
        i = i + 1;
    }
    return s;
}

@total @span(p, cap) fn tail(p: u64, cap: u64, o: u64, n: u64) -> u64 {
    if o > cap || n > cap - o { return 0; }
    return sum64(p + o, n);
}

fn main() -> u64 { return 0; }
