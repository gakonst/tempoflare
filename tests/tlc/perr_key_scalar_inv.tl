ledger t;
state a: address;
state m: map[address] u256;
invariant i[v: address]: m[a] <= m[v];
