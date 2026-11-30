ledger caps;
const C0: address = 1;
const C1: address = 2;
state m: map[address] u256;
op f(a: u256) {
    require a <= 1000 else E0;
    m[C0] = a;
    m[C1] = a;
}
