// aara (E173): a walk's length is unbounded, so a clause must cover each
// pass: a coefficient below the body's cost fails for a long enough list.
ledger aara_rwalk lang2;

state head: u128;
state next: map[u128] u128;
state qty: map[u128] u256;
state acc: u256;

op total() cost (sload 100 + len(v)) {
    walk v from head next next {
        acc = qty[v];
    }
}
