// aara (E174): a resource stated twice.
ledger aara_twice;

state a: u256;

op f(x: u256) cost (sstore 1, sload 0, sstore 2) {
    a = x;
}
