ledger t;
state a: address;
op f() { require a < a else E; }
