// Mutable account bindings currently require persistent packed mode so
// their ordered flush has exactly the existing call-end error protocol.
ledger bad_acct_mut_unpacked;
state word: map[address] u256;
op touch(who: address) { word[who] = 1; }
node account t_acct;
node slot word = 7 field 4 8 account mut;
node entry touch;
