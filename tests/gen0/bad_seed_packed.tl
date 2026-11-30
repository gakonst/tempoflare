// Reject an entry seed in a packed program: its words go through the cache.
ledger bad_seed_packed;

state lo: u256;
state hi: u256;

op bump() {
    require lo < 1000 else UnderOverflow;
    lo += 1;
    hi = lo;
}

node account t_acct;
node slot lo = 2 field 0 8;
node slot hi = 2 field 8 24;
node entry bump metered seed lo;
node abi_group bad_seed_packed;
node revert UnderOverflow = panic 0x11;
