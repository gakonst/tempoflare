ledger t;
state m: map[address] u256;
invariant i[v: u256]: m[v] <= 1;
