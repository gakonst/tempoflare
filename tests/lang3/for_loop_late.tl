ledger for_loop_late;
// Rejected: a loop that writes must be the op's last statement and hold no
// require (a revert in a later iteration would follow earlier writes).
state m: map[address] bool;
state n: u256;

op a(xs: address[4]) {
    for x in xs {
        m[x] = true;
    }
    n = 1;
}
