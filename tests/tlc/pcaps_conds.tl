ledger caps;
state s: u256;
op f(a: u256) {
    require a <= 1 else E1;
    require a <= 2 else E2;
    require a <= 3 else E3;
    require a <= 4 else E4;
    require a <= 5 else E5;
    require a <= 6 else E6;
    require a <= 7 else E7;
    require a <= 8 else E8;
    require a <= 9 else E9;
    require a <= 10 else E10;
    require a <= 11 else E11;
    require a <= 12 else E12;
    require a <= 13 else E13;
    require a <= 14 else E14;
    require a <= 15 else E15;
    require a <= 16 else E16;
    require a <= 17 else E17;
    s = a;
}
