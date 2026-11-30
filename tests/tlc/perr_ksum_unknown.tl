ledger t;
state s: u256;
invariant i[v: address]: sum(x[v]) <= s;
