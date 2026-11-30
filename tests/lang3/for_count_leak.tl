// Negative: a certificate for one entry must not constrain the next op.
ledger for_count_leak;
state n: u256;
invariant count_bound: n <= 4;
op good(xs: address[4]) {
    n = 0;
    for x in xs {
        n += 1;
    }
}
op over(xs: address[4]) {
    for x in xs {
        n += 1;
    }
}
