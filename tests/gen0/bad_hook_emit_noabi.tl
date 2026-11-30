// Reject an emit on an op with no abi declaration.
ledger bad_hook;
state bal: map[bytes32] u256;
op burn(sender: address, k: bytes32) { bal[k] = 0; }
node account t_acct;
node slot bal = 3;
node abi_group bad_hook;
node emit burn host t_log;
