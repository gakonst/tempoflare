ledger t;
state n: map[address] address;
state a: address;
invariant i: n[a] == a;
