// Reject a hook on an op with no abi declaration.
ledger bad_hook;
state bal: map[bytes32] u256;
state burnt: u256;
invariant solvent: sum(bal) == burnt;
op burn(sender: address, k: bytes32) { burnt -= bal[k]; bal[k] = 0; }
node account t_acct;
node slot bal = 3;
node ghost burnt;
node abi_group bad_hook;
node hook burn burnt host t_hook;
