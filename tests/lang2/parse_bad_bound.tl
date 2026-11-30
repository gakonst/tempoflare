// rejected: a bound variable outside a keyed invariant.
ledger bad;
state registered: map[address] u256;
invariant one[a: address]: registered[a] <= 1;
invariant two: registered[a] <= 1;
