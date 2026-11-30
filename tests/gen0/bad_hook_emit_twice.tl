// Reject two emits of one op.
ledger bad_hook;
state bal: map[bytes32] u256;
op burn(sender: address, k: bytes32) { bal[k] = 0; }
node account t_acct;
node slot bal = 3;
node abi_group bad_hook;
node abi burn = 0x55555555 caller sender mut arg k bytes t_key;
node emit burn host t_log;
node emit burn host t_log2;
