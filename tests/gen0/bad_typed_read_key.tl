// Unsupported bytes32 key: do not interpret its pointer as a numeric id.
ledger bad_typed_read_key;
state master: map[bytes32] address;
state out_addr: address;
op get_master(id: bytes32) { out_addr = master[id]; }
node account t_acct;
node slot master = 0 field 12 20;
node ghost out_addr;
node read master;
