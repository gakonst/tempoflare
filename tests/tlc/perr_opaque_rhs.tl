ledger t;
state a: address;
state h: bytes32;
op f() { require a == h else E; }
