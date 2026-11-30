// Unsupported scalar shape: the typed read is a single-key map operation.
ledger bad_typed_read_scalar;
state master: address;
state out_addr: address;
op get_master() { out_addr = master; }
node account t_acct;
node slot master = 0 field 12 20;
node ghost out_addr;
node read master;
