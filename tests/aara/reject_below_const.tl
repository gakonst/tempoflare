// aara (E173): the constant is below the worst path's (the else branch reads
// three cells and writes two).
ledger aara_below_const;

state a: u256;
state b: u256;
state flag: bool;

op g(x: u256) cost (sload 2, sstore 2) {
    if flag {
        a = x;
    } else {
        a = b;
        b = a;
    }
}
