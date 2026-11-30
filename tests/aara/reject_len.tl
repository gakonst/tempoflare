// aara (E172): len(X) of a name that is not a sized list of the op.
ledger aara_len;

state a: u256;

op f(x: u256, xs: list[address; <= 4]) cost (sstore 1 + len(x)) {
    a = x;
}
