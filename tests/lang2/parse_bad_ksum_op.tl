// rejected: sum(m[k]) inside an op.
ledger bad;
state bal: map[address][address] u256;
state s: u256;
op f(t: address) {
    s = sum(bal[t]);
}
