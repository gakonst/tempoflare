// lang3: * by a non-constant parses as MulV (ek 11); was a type error.
ledger bad;
state s: u256;
op f(x: u256, y: u256) {
    s = x * y;
}
