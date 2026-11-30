ledger caps;
state s: u256;
op f0(a: u256) {
    require a <= s else E;
    s -= a;
}
op f1(a: u256) {
    require a <= s else E;
    s -= a;
}
op f2(a: u256) {
    require a <= s else E;
    s -= a;
}
op f3(a: u256) {
    require a <= s else E;
    s -= a;
}
op f4(a: u256) {
    require a <= s else E;
    s -= a;
}
