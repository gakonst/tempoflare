// q=floor(max/H)=H-1, so a claimed upper bound H-2 is false.
ledger bad_offbyone_bound;
const C: u256 = 340282366920938463463374607431768211456;
state result: u256;
invariant bound: result <= 340282366920938463463374607431768211454;
op divide(x: u256) { result = x / C; }
