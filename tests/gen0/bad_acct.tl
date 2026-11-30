// gen0 must reject: an account cell on a state (it is read only, of
// another account).

ledger bad_acct;

state their_word: map[address] u256;

op touch(who: address) {
    their_word[who] = 1;
}

node account t_acct;
node slot their_word = 7 field 4 8 account;
node entry touch;
