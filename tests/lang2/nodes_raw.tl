// lang2 feature (b): map cells as keys (key nodes), read at pre-state, u64 fit.
ledger nodes;

state ptr: u256;
state ring: map[u64] u256;
state seen: map[u64] u256;

invariant ptr_bound: ptr <= 18446744073709551615;

op mark(i: u64) {
    require ring[ptr] <= 18446744073709551615 else Big;
    ring[i] = 5;
    seen[ring[ptr]] = 1;
}

op put(i: u64, v: u64) {
    ring[i] = v;
}
