// gen0 must reject: "checked W" on a field cell (its width is the field's),
// or with W outside 1..31.

ledger bad_narrow_checked_field;

state bal: map[address] u256;

op set(a: address, x: u64) {
    bal[a] = x;
}

node account t_acct;
node slot bal = 1 field 24 8 checked 8;
node entry set;
