// A fit guard through a wrapping difference: wsub(cap, o) wraps to a huge
// value when o > cap, so n <= wsub(cap, o) bounds nothing.
// Expected: tl0c: error 65 line 18 (the call sum8(p + o, n))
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

@total @span(p, cap) fn tail(p: u64, cap: u64, o: u64, n: u64) -> u64 {
    if n > wsub(cap, o) { return 0; }
    return sum8(p + o, n);
}

fn main() -> u64 { return 0; }
