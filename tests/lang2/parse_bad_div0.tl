// rejected: / by the constant 0.
ledger bad;
state s: u256;
op f(x: u256) {
    s = x / 0;
}
