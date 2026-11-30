// pv_sums.tl with sum8's @span(p, n) cut (and sum8 @trusted, so the
// build allows its unproven sites): its p + i is no longer proven and keeps
// its jb trap; its i + 1 is still proven by the loop's i < n. Runs: exit 42.
const SPAN_MAX = 140737488355328;
var buf: [u8; 64];

@trusted("test: sum8 without its span") fn sum8(p: u64, n: u64) -> u64 {
    let s = 0;
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s ^ load8(p + i);
        i = i + 1;
    }
    return s;
}

@total fn under(a: u64, b: u64) -> u64 {
    if a < 1000 && b < 1000 {
        return a + b;
    }
    return 0;
}

@pre(x < 100) fn bump(x: u64) -> u64 {
    return x + 18446744073709551515;
}

@pre(x < 100) fn bump_open(x: u64) -> u64 {
    return x + 18446744073709551515;
}

@trusted("test: an unchecked caller of bump_open") fn tcall(v: u64) -> u64 {
    return bump_open(v);
}

@trusted("test: a + of values nothing bounds") fn add2(a: u64, b: u64) -> u64 {
    return a + b;
}

fn main() -> u64 {
    let q = bufaddr(buf);
    let i = 0;
    while i < 64 fuel 64 {
        store8(q + i, i & 255);
        i = i + 1;
    }
    let s = sum8(q, 64);
    let w = wadd(18446744073709551615, 43);
    let b = bump(5);
    let c = tcall(6);
    if b == c {
        return 0;
    }
    let d = add2(41, 1);
    return s ^ w ^ under(d, 0) ^ 42;
}
