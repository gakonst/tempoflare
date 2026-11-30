// aara (E171): an unknown resource name.
ledger aara_res;

state a: u256;

op f(x: u256) cost (sload 1, gas 3) {
    a = x;
}
