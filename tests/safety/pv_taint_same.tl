// Taint (tl0c/safety.tl sf_pv_taint): a function the narrower rules still
// mark keeps exactly the marks the wider rules gave its callees. tcall
// (@trusted) passes walk a pointer with no span: walk's @span(p, n) is
// unproven there (rule 1), so its p + i keeps its trap. Its callees: fill,
// with a contract on its parameters, is marked too (rule 3) and keeps its
// q + k trap; idx, whose @pre walk proves by a guard, compiles as before
// (no entry check, its index check proven); mk, with only a
// @span(return, ...), is not marked, and walk, which takes its result, is
// already. These sums are the same as before the narrower rules.
// Runs: exit 42.
const SPAN_MAX = 140737488355328;
var buf: [u8; 64];
var tab: [u64; 65];

@total @span(q, m) fn fill(q: u64, m: u64) -> u64 {
    let k = 0;
    while k < m fuel SPAN_MAX {
        store8(q + k, 1);
        k = k + 1;
    }
    return m;
}

@total @pre(j <= 64) fn idx(j: u64) -> u64 {
    return tab[j] & 1;
}

@total @span(return, 64) fn mk() -> u64 {
    return bufaddr(buf);
}

@total @span(p, n) fn walk(p: u64, n: u64) -> u64 {
    fill(p, n);
    let r = mk();
    let s = load8(r + 1);
    let i = 0;
    while i < n fuel SPAN_MAX {
        s = s | load8(p + i);
        i = i + 1;
    }
    if n <= 64 {
        s = s | idx(n);
    }
    return s;
}

@trusted("test: a pointer with no span") fn tcall(a: u64) -> u64 {
    return walk(a, 64);
}

fn main() -> u64 {
    return tcall(bufaddr(buf)) ^ 43;
}
