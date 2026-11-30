ledger caps;
state s: u256;
invariant i0: s <= 1000;
invariant i1: s <= 1001;
invariant i2: s <= 1002;
invariant i3: s <= 1003;
invariant i4: s <= 1004;
op f(a: u256) {
    require a <= s else E;
    s -= a;
}
