ledger for_loop_nested;
// Rejected: loops are only allowed at an op's top level.
state m: map[address] bool;

op b(xs: address[4]) {
    for x in xs {
        for y in xs {
            m[y] = true;
        }
    }
}
