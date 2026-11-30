// gen0 unit test (tests/gen0/run.sh): the bytes of a packed word no cell
// holds ("node pad", src-tl/gen0.tl). rec's word is written whole by the
// reference (a struct store, which from T4 starts the word from zero), so
// its pad is whole: every write of typ or admin clears it from T4 and keeps
// it before. lo's word is written field by field (kept): its pad stays at
// every fork. The fixed shape of tests/gen0/bad_pad_unused.tl (#672).

ledger pad_whole;

state typ: map[u64] u256;
state admin: map[u64] u256;
state lo: u256;
state hi: u256;

op create(k: u64, t: u64, a: u64) {
    typ[k] = t;
    admin[k] = a;
}

op set_admin(k: u64, a: u64) {
    admin[k] = a;
}

op set_lo(x: u64) {
    lo = x;
}

node account t_acct;
node slot typ = 3 field 31 1;
node slot admin = 3 field 11 20;
node slot lo = 4 field 24 8;
node slot hi = 4 field 16 8;
node pad 3 field 0 11 whole;
node pad 4 field 0 16 kept;
node entry create;
node entry set_admin;
node entry set_lo;
