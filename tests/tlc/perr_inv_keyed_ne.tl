ledger t;
state m: map[address] u256;
invariant i[v: address]: m[v] != 1;
