ledger t;
state m: map[address][address] u256;
state s: u256;
op f(p: address) { s = sum(m[p]); }
