// The account key may be t_acct itself: these cells then alias slot 7.
// Reject even disjoint fields rather than assume a separate logical map.
ledger bad_acct_mut_self_alias;
state pad: u256;
state their_word: map[address] u256;
op touch(who: address) { their_word[who] = 1; }
node account t_acct;
node slot pad = 7 field 30 1;
node slot their_word = 7 field 4 8 account mut;
node entry touch;
