ledger caps;
state s0: u256;
op f(a: u256, b: u256) {
    require a <= 1000 else E0;
    require b <= 1000 else E1;
    s0 = (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + (b + a))))))))))))))))))))))))))))));
}
