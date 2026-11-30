ledger caps;
state s: u256;
guard g0: s <= 100 before s;
guard g1: s <= 101 before s;
guard g2: s <= 102 before s;
guard g3: s <= 103 before s;
guard g4: s <= 104 before s;
op f(a: u256) {
    require a <= s && s <= 100 else E;
    s -= a;
}
