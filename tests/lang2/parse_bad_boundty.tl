// rejected: the bound variable keying a map of another key type.
ledger bad;
state registered: map[u64] u256;
invariant one[a: address]: registered[a] <= 1;
