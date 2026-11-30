// Unsupported unbounded numeric value: do not silently publish its low64.
ledger bad_typed_read_full_word;
state master: map[address] u256;
state out_word: u256;
op get_master(id: address) { out_word = master[id]; }
node account t_acct;
node slot master = 0;
node ghost out_word;
node read master;
