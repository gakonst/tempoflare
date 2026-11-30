// Negative: m's certified bound must not bound the unrelated scalar n.
ledger for_count_wrongscalar;
state m: u256;
state n: u256;
invariant count_bound: n <= 4;
op over(xs: address[4]) {
    m = 0;
    for x in xs {
        m += 1;
        n += 1;
    }
}
