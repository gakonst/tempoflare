// aara (E173): a stated bound below the inferred one. The per-element
// coefficient is too small: at |xs| = 32 the op does 2 + 2 * 32 reads.
ledger aara_below;

state a: map[address] u256;
state b: map[address] u256;
state c: u256;

op f(p: address, xs: list[address; <= 32]) cost (sload 10 + len(xs)) {
    for x in xs {
        require a[x] <= b[x] else Order;
    }
    require c <= 100 else Big;
    c = a[p];
}
