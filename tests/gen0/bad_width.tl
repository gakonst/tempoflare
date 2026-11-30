// gen0 must reject: a field past the word (OFF + WIDTH > 32).

ledger packed;

state lo: u256;
state hi: u256;
state flag: map[address] u256;

op set(x: u64, y: u64) {
    lo = x;
    hi = y;
}

op bump() {
    if lo < 1000 {
        lo += 1;
    }
}

op mark(a: address, b: address) {
    flag[a] = 1;
    flag[b] = 2;
}

node account t_acct;
node slot lo = 3 field 24 8;
node slot hi = 3 field 16 8;
node slot flag = 4 field 30 3;
node entry set;
node entry bump;
node entry mark;
