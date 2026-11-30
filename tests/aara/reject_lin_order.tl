// aara (E173): a clause in tl0c's term order, len(X) * K + C, below the
// inferred bound: both loops hash each element's key, two per element.
ledger aara_lin_order_below;

state weight: map[address] u256;
state seen: map[address] bool;

op tally(p: address, xs: list[address; <= 64]) cost (keccak len(xs) * 1 + 1) {
    for x in xs {
        require weight[x] <= 1000 else Heavy;
    }
    for x in xs {
        seen[x] = true;
    }
}
