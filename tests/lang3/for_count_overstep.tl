// Negative: two increment sites must not gain the capacity - 1 fact.
// A length-4 call would produce n = 8, breaking count_bound.
ledger for_count_overstep;
state n: u256;
invariant count_bound: n <= 4;
op over(xs: address[4]) {
    n = 0;
    for x in xs {
        n += 1;
        n += 1;
    }
}

// A single write site is insufficient when its increment is not one.
op double(xs: address[4]) {
    n = 0;
    for x in xs {
        n += 2;
    }
}
