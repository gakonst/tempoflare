// gen0 must reject (tests/gen0/run.sh, exit 4): a pad over bytes a cell
// holds (admin's 11..30).

ledger bad_pad_overlap;

state typ: map[u64] u256;
state admin: map[u64] u256;

op create(k: u64, t: u64, a: u64) {
    typ[k] = t;
    admin[k] = a;
}

node account t_acct;
node slot typ = 3 field 31 1;
node slot admin = 3 field 11 20;
node pad 3 field 0 12 whole;
node entry create;
