ledger t;
state m: map[address] u256;
op f(k: u256) { m[k] = 1; }
