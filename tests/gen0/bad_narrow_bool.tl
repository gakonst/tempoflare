// gen0 must reject: a bool alone in its persistent word read as one byte.
// The reference's bool::from_word is the whole word != 0, so a byte read
// misses a nonzero high byte; keep it a whole-word cell.

ledger bad_narrow_bool;

state flag: map[address] bool;

op set(a: address) {
    require !flag[a] else Taken;
    flag[a] = true;
}

node account t_acct;
node slot flag = 1 field 31 1;
node entry set;
