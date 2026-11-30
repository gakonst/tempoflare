ledger t;
state m: map[address] u256;
state s: u256;
invariant i[v: address]: sum(m[v]) <= s;
