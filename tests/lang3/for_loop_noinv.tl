ledger for_loop_noinv;
// Rejected: a loop body that writes must keep the invariants by itself
// (over() grows total with no bound); grow() keeps it.
state total: u256;
state m: map[address] bool;

invariant total_bound: total <= 1000;

op grow(xs: address[4]) {
    for x in xs {
        if total < 1000 {
            total += 1;
        }
    }
}

op over(xs: address[4]) {
    for x in xs {
        total += 1;
    }
}
