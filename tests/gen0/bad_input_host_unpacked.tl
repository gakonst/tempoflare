// Reject malformed opt-in NP-status input bindings (static candidate): a
// host input of an unpacked program with a transient cell, whose writes
// have no P_pflush to order the host against.
ledger bad_input_host;
extern factory: map[address] bool;
state pad: u256;
state seen: u256;
op touch(who: address) { seen = 1; if factory[who] { pad = 1; } }
node account t_acct;
node slot pad = 2;
node slot seen = 3 transient;
node input factory host t_factory metered;
node entry touch metered;
node abi_group bad_input_host;
