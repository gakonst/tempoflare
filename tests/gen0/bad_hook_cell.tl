// Reject a hook on a cell that is not a ghost (node hook OP CELL host FN).
ledger bad_hook;
state bal: map[bytes32] u256;
state burnt: u256;
invariant solvent: sum(bal) == burnt;
op burn(sender: address, k: bytes32) { burnt -= bal[k]; bal[k] = 0; }
node account t_acct;
node slot bal = 3;
node slot burnt = 4;
node abi_group bad_hook;
node abi burn = 0x55555555 caller sender mut arg k bytes t_key;
node hook burn burnt host t_hook;
