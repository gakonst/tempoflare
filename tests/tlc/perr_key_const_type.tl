ledger t;
const C: u64 = 1;
state m: map[address] u256;
op f() { m[C] = 1; }
