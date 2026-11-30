// Negative: '= 1' is not the zero-based certificate. Length 4 reaches 5.
ledger for_count_nonzero;
state n: u256;
invariant count_bound: n <= 4;
op over(xs: address[4]) {
    n = 1;
    for x in xs {
        n += 1;
    }
}
