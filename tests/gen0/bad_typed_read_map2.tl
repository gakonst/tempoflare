// Unsupported two-key map: never silently drop its second key.
ledger bad_typed_read_map2;
state master: map[u64][address] address;
state out_addr: address;
op get_master(id: u64, who: address) { out_addr = master[id][who]; }
node account t_acct;
node slot master = 0 field 12 20;
node ghost out_addr;
node read master;
