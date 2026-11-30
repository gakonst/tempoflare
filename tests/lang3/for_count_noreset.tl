// Negative: even a unique increment cannot assume a zero-based count
// without its base case. A length-4 call starting at n = 4 reaches 8.
ledger for_count_noreset;
state n: u256;
invariant count_bound: n <= 4;
op over(xs: address[4]) {
    for x in xs {
        n += 1;
    }
}

// The reset is not unconditional and cannot establish the base case.
op maybe(tag: u256, xs: address[4]) {
    if tag == 1 {
        n = 0;
    }
    for x in xs {
        n += 1;
    }
}
