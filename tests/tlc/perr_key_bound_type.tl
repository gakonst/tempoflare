ledger t;
state m: map[address] u256;
invariant i[v: u64]: m[v] <= 1;
