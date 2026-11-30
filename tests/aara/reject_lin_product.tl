// aara (E170): a term with two sizes (len(X) * len(X)) is not linear.
ledger aara_lin_product;

state seen: map[address] bool;

op mark(xs: list[address; <= 64]) cost (sstore len(xs) * len(xs)) {
    for x in xs {
        seen[x] = true;
    }
}
