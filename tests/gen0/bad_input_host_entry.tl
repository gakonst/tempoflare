// Reject malformed opt-in NP-status input bindings (static candidate).
ledger bad_input_host;
extern factory: map[address] bool;
state pad: u256;
op touch(who: address) { if factory[who] { pad = 1; } }
node account t_acct;
node slot pad = 4 field 30 1;
node pad 4 field 0 30 kept;
node pad 4 field 31 1 kept;
node input factory host t_factory metered;
node entry touch;
node abi_group bad_input_host;
