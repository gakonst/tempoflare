ledger t;
state m: map[address] u256;
op f(p: address) { m[x[p]] = 1; }
