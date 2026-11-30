ledger caps;
state s: u256;
guard g0: s <= 100 before s;
guard g1: s <= 101 before s;
guard g2: s <= 102 before s;
op f0(a: u256) {
    require a <= s && s <= 100 else E;
    s -= a;
}
op f1(a: u256) {
    require a <= s && s <= 100 else E;
    s -= a;
}
op f2(a: u256) {
    require a <= s && s <= 100 else E;
    s -= a;
}
