// gen0 unit test (tests/gen0/run.sh): persistent packed field cells. Two
// scalars share slot 3's word, a map's cell is a field that does not end
// its word.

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
node slot flag = 4 field 30 1;
node pad 3 field 0 16 kept;
node pad 4 field 0 30 kept;
node pad 4 field 31 1 kept;
node entry set;
node entry bump;
node entry mark;
