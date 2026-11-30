// Reject an entry seed on a map: only a scalar slot cell's word is seeded.
ledger bad_seed_map;

state counts: map[address] u256;

op bump(who: address) {
    require counts[who] < 1000 else UnderOverflow;
    counts[who] += 1;
}

node account t_acct;
node slot counts = 2;
node entry bump metered seed counts;
node abi_group bad_seed_map;
node revert UnderOverflow = panic 0x11;
