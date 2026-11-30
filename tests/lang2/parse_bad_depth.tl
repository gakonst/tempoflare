// rejected: a key nested four cells deep inside the written key.
ledger bad;
state p: u256;
state m: map[u64] u256;
op f() {
    m[m[m[m[m[p]]]]] = 1;
}
