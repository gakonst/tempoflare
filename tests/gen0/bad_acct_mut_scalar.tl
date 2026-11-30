// The mutable account binding rejects this shape before emitting code.
ledger bad_acct_mut;
state pad: u256;
state their_word: u256;
op touch(who: address) {
    their_word = 1;
}
node account t_acct;
node slot pad = 4 field 30 1;
node slot their_word = 7 field 4 8 account mut;
node entry touch;
