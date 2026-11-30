// The scalar's effective slot is 6 + 1 = 7. Declaration order reversed
// relative to bad_acct_mut_self_alias, and numeral spelling differs.
ledger bad_acct_mut_self_word;
state their_word: map[address] u256;
state pad: u256;
op touch(who: address) { their_word[who] = 1; }
node account t_acct;
node slot their_word = 0x07 field 4 8 account mut;
node slot pad = 6 word 1 field 30 1;
node entry touch;
