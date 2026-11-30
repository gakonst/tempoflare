// gen0 must reject: the bytes argument is also the caller.

ledger bytes_caller;

state bal: map[bytes32] u256;
state out: u256;

op see(k: bytes32) {
    out = bal[k];
}

node account t_acct;
node slot bal = 3;
node ghost out;
node abi_group bytes_caller;
node abi see = 0x55555555 caller k arg k bytes t_key;
