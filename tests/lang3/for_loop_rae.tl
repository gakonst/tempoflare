ledger for_loop_rae;
// Rejected: a loop of requires after a write.
state m: map[address] bool;
state n: u256;

op e(xs: address[4]) {
    n = 1;
    for x in xs {
        require !m[x] else Blocked;
    }
}
