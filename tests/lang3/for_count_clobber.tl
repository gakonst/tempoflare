// Negative: a clobber in either branch invalidates the certificate even
// though the other branch has exactly one += 1 site. [1, 0] reaches 5.
ledger for_count_clobber;
state n: u256;
invariant count_bound: n <= 4;
op over(xs: u256[4]) {
    n = 0;
    for x in xs {
        if x == 1 {
            n = 4;
        } else {
            n += 1;
        }
    }
}
