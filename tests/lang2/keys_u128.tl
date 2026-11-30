// Language cover for u128 map keys (the reference's Mapping<u128, _>): a
// u128 parameter, a u128 cell (a linked next pointer) keying the same map,
// aliasing the parameter, and a u256 scalar proved to fit.
ledger keys128;

state next: map[u128] u128;
state amt: map[u128] u256;
state head: u256;

invariant head_bound: head <= 340282366920938463463374607431768211455;

op link(id: u128, nx: u128) {
    next[id] = nx;
}

op bump(id: u128) {
    require amt[next[id]] < 1000 else Big;
    amt[next[id]] += 1;
}

op move(id: u128) {
    amt[id] = 0;
    amt[next[id]] = 5;
}

op top(v: u128) {
    head = v;
    amt[v] = 7;
}

op mark() {
    amt[head] = 9;
}
