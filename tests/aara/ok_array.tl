// aara: the older array spelling T[N] is the same sized list, and a clause
// may state more than the bound (a looser bound is fine) or only some
// resources.
ledger aara_array;

state seen: map[address] u256;
state count: u256;

op touch(xs: address[8]) cost (sload 100 + len(xs), sstore 2 * len(xs) + 1) {
    count = 0;
    for x in xs {
        seen[x] = count;
    }
}
