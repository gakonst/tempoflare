// aara: a clause whose terms come in any order and whose products put the
// size first (len(X) * K), as tl0c's linear budgets write them (K * p,
// p * K, the constant anywhere). It states the inferred bound exactly;
// tlc check accepts it.
ledger aara_lin_order;

state total: u256;
state weight: map[address] u256;
state seen: map[address] bool;

op tally(p: address, xs: list[address; <= 64])
    cost (sload len(xs) * 1 + 1, sstore len(xs) + 1, keccak 1 + len(xs) * 2, log len(xs) * 1, ops 2 * len(xs) + 2) {
    for x in xs {
        require weight[x] <= 1000 else Heavy;
    }
    total = weight[p];
    for x in xs {
        seen[x] = true;
    }
}

node event tally = 0x01 (p) 1 each xs;
