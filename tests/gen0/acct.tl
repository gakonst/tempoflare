// gen0 unit test (tests/gen0/run.sh): an account cell ("node slot C = N
// field OFF WIDTH account"): an extern map by address whose value is a
// packed field of slot N of the account its key names (a token's own
// policy word, as TIP-403's legacy_transfer_policy_id reads it), read
// metered from that account and never written.

ledger acct;

extern their_word: map[address] u64;

state got: u256;
// a packed cell, so the entry can run metered (its abi_group gives the
// entry's P_rev)
state pad: u256;

op copy(who: address) {
    got = their_word[who];
}

node account t_acct;
node slot their_word = 7 field 4 8 account;
node slot got = 2;
node slot pad = 4 field 30 1;
node pad 4 field 0 30 kept;
node pad 4 field 31 1 kept;
node entry copy metered;
node abi_group acct;
