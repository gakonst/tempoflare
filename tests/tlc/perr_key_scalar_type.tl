ledger t;
state a: bytes32;
state m: map[address] u256;
op f() { m[a] = 1; }
