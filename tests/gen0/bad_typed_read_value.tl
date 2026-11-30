// Unsupported full-width value: do not truncate it through legacy load64.
ledger bad_typed_read_value;
state master: map[address] bytes32;
state out_word: bytes32;
op get_master(id: address) { out_word = master[id]; }
node account t_acct;
node slot master = 0;
node ghost out_word;
node read master;
