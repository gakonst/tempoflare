// Unsupported u64-keyed numeric result: no accidental new scalar overload.
ledger bad_typed_read_numeric;
state master: map[u64] u256;
state out_word: u256;
op get_master(id: u64) { out_word = master[id]; }
node account t_acct;
node slot master = 0 field 24 8;
node ghost out_word;
node read master;
