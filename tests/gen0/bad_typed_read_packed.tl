// Unsupported packed address: this narrow read adds no packed cache state.
ledger bad_typed_read_packed;
state master: map[u64] address;
state out_addr: address;
op get_master(id: u64) { out_addr = master[id]; }
node account t_acct;
node slot master = 0 field 8 20;
node pad 0 field 0 8 kept;
node pad 0 field 28 4 kept;
node ghost out_addr;
node read master;
