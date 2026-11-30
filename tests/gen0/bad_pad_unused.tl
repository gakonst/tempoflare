// gen0 must reject (tests/gen0/run.sh, exit 4 naming typ's line): the
// shape of #672's bug. A packed record word (TIP-403's PolicyRecord: type
// at byte 31, admin at 11..30) leaves bytes 0..10 to no cell, so gen0 had
// no way to know the reference writes the struct whole and clears them
// from T4: the node kept them at every fork. tests/gen0/pad_whole.tl is the
// fixed shape (node pad 3 field 0 11 whole).

ledger bad_pad_unused;

state typ: map[u64] u256;
state admin: map[u64] u256;

op create(k: u64, t: u64, a: u64) {
    typ[k] = t;
    admin[k] = a;
}

node account t_acct;
node slot typ = 3 field 31 1;
node slot admin = 3 field 11 20;
node entry create;
