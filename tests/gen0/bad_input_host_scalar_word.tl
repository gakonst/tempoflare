// Reject a scalar host input of a non-bool extern.
ledger bad_input_host;
extern level: u64;
state bal: map[bytes32] u256;
op burn(sender: address, k: bytes32) { require level > 0 else Low; bal[k] = 0; }
node account t_acct;
node slot bal = 3;
node input level host t_level metered;
node revert Low = 0x11111111;
node abi_group bad_input_host;
node abi burn = 0x55555555 caller sender mut arg k bytes t_key;
