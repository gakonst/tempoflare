ledger t;
state m: map[address] bool;
state s: u256;
invariant i: sum(m) == s;
