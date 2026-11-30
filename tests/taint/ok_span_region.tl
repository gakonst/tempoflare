// A @span pair's length is bounded by bytes that exist: t_sum's n (and
// t_sum0's, its first parameter) is no sink parameter even though its
// loop's fuel is large, so a caller that proves the span against its own
// region (a length checked against the caller's span bn, which is not a
// constant: one caller passes an arena block of any size) passes a tainted
// length.
// Runs: exit 0
@untrusted fn rd_len() -> u64 {
    return argc();
}

var t_buf: [u8; 64];

@span(return, n) @trusted("test: the arena") fn t_alloc(n: u64) -> u64 {
    return arena_alloc(n);
}

@span(p, n) fn t_sum(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 18446744073709551615 {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s;
}

@span(p, n) fn t_sum0(n: u64, p: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel 18446744073709551615 {
        s = s | load8(p + i);
        i = i + 1;
    }
    return s;
}

@span(b, bn) fn t_take(b: u64, bn: u64) -> u64 {
    let r = rd_len();
    if r > bn {
        return 0;
    }
    return t_sum(b, r) ^ t_sum0(r, b);
}

fn main() -> u64 {
    if t_take(bufaddr(t_buf), 64) > 255 {
        return 1;
    }
    let k = argc();
    let q = t_alloc(k);
    if t_take(q, k) > 255 {
        return 1;
    }
    return 0;
}
