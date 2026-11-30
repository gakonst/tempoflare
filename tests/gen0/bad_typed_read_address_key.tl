// Unsupported address-keyed address result: must not fall into load64.
ledger bad_typed_read_address_key;
state master: map[address] address;
state out_addr: address;
op get_master(id: address) { out_addr = master[id]; }
node account t_acct;
node slot master = 0 field 12 20;
node ghost out_addr;
node read master;
