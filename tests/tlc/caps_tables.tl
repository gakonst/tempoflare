ledger caps;
state s: u256;
op f(a: u256) {
    require s <= 1000000 else Big;
    require a <= 1000 else E0;
    require a <= 1001 else E1;
    require a <= 1002 else E2;
    require a <= 1003 else E3;
    require a <= 1004 else E4;
    require a <= 1005 else E5;
    require a <= 1006 else E6;
    require a <= 1007 else E7;
    require a <= 1008 else E8;
    require a <= 1009 else E9;
    require a <= 1010 else E10;
    require a <= 1011 else E11;
    require a <= 1012 else E12;
    require a <= 1013 else E13;
    require a <= 1014 else E14;
    require a <= 1015 else E15;
    require a <= 1016 else E16;
    require a <= 1017 else E17;
    require a <= 1018 else E18;
    require a <= 1019 else E19;
    s += a;
}
