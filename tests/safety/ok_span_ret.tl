// Return spans and sub-span calls (tl0c/region.tl). @span(return, n) says
// the result has n bytes mapped: every return of a checked function proves
// it (another return span of the same length, a span it was passed), a
// @trusted one's is trusted, and each caller's result is a span of its
// length argument. f(p + i, n - i) passes the rest of p's span: the
// subtraction traps unless i <= n. Runs: exit 42.
const SPAN_MAX = 140737488355328;

@total @span(p, n) fn fill(p: u64, n: u64, v: u64) -> u64 {
    let i = 0;
    while i < n fuel SPAN_MAX {
        store8(p + i, v & 255);
        i = i + 1;
    }
    return 0;
}

@total @span(p, n) fn sum8(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s;
}

@trusted("arena_alloc halts when the arena is full") @span(return, n) fn take(n: u64) -> u64 {
    return arena_alloc(n);
}

@total @span(return, n) fn take_zero(n: u64) -> u64 {
    let p = take(n);
    fill(p, n, 0);
    return p;
}

@total @span(return, 16) fn take16() -> u64 {
    return take(16);
}

@total @span(p, n) fn tail_sum(p: u64, n: u64, i: u64) -> u64 {
    if i > n {
        return 0;
    }
    return sum8(p + i, n - i);
}

fn main() -> u64 {
    let n = 40;
    let p = take_zero(n);
    fill(p, n, 1);
    store8(p + 39, 43);
    let q = take16();
    fill(q, 16, 2);
    return tail_sum(p, n, 30) ^ sum8(q, 16) ^ sum8(q + 4, 16 - 4);
}
