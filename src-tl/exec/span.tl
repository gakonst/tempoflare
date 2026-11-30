// span.tl: mem.tl's bounds-checked arena accessors (src-tl/lib/mem.tl) for
// exec files that are also in the pure SPF core (alist.tl, logs.tl,
// trace.tl). The same contract: a span is (base, n), each accessor is
// @trusted (its raw load or store and base + i * size are audited here), its
// @pre makes every checked caller prove the index, and a caller that breaks
// it halts. It halts through rt_fatal, which exits in src-tl/rt.tl and traps
// in src-tl/spf/rt_core.tl, where exit is not allowed.

@deterministic;

const SPAN_BAD = 70;

@halts("unreviewed") @span(base, n * 8) @pre(i < n) fn span_ld64(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        rt_fatal(SPAN_BAD);
        return 0;
    }
    return load64(base + i * 8);
}

@halts("unreviewed") @span(base, n * 8) @pre(i < n) fn span_st64(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n {
        rt_fatal(SPAN_BAD);
        return 0;
    }
    store64(base + i * 8, v);
    return 0;
}

@halts("unreviewed") @span(base, n) @pre(i < n) fn span_ld8(base: u64, n: u64, i: u64) -> u64 {
    if i >= n {
        rt_fatal(SPAN_BAD);
        return 0;
    }
    return load8(base + i);
}

@halts("unreviewed") @span(base, n) @pre(i < n && v <= 255) fn span_st8(base: u64, n: u64, i: u64, v: u64) -> u64 {
    if i >= n || v > 255 {
        rt_fatal(SPAN_BAD);
        return 0;
    }
    store8(base + i, v);
    return 0;
}

// d[0..n] = s[0..n], 8 bytes at a time then the tail, front to back (the
// ranges do not overlap, or d < s).
@span(d, n, s, n) @pre(n <= 8589934592) fn ex_copy_s(d: u64, s: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1073741824 {
        if n - i < 8 {
            break;
        }
        store64(d + i, load64(s + i));
        i = i + 8;
    }
    while i < n fuel 8589934592 {
        store8(d + i, load8(s + i));
        i = i + 1;
    }
    return 0;
}

// a[0..n] = 0, 8 bytes at a time then the tail.
@span(a, n) @pre(n <= 8589934592) fn ex_zero_s(a: u64, n: u64) -> u64 {
    let i = 0;
    while i < n fuel 1073741824 {
        if n - i < 8 {
            break;
        }
        store64(a + i, 0);
        i = i + 8;
    }
    while i < n fuel 8589934592 {
        store8(a + i, 0);
        i = i + 1;
    }
    return 0;
}

