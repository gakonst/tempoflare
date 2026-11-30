ledger t;
state n: map[address] bytes32;
state m: map[address] u256;
op f(p: address) { m[n[p]] = 1; }
