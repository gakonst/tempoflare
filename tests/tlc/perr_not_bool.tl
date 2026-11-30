ledger t;
state s: u256;
op f() { require !s else E; }
