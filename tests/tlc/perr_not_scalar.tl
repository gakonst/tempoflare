ledger t;
state m: map[address] u256;
invariant i: m == sum(m);
