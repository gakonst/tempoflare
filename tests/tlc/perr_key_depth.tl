ledger t;
state n: map[address] address;
op f(p: address) { n[n[n[n[n[p]]]]] = p; }
