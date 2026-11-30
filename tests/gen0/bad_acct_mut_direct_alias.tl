// A direct map can name slot 7 at t_acct, so it is not a separate cell
// namespace from the mutable account map.
ledger bad_acct_mut_direct_alias;
state pad: u256;
state direct_word: map[address] u256;
state their_word: map[address] u256;
op touch(who: address) { their_word[who] = 1; }
node account t_acct;
node slot pad = 4 field 30 1;
node slot direct_word = direct;
node slot their_word = 7 field 4 8 account mut;
node entry touch;
