// gen0 must reject: two bytes arguments in one abi declaration.

ledger bytes_twice;

state bal: map[bytes32] u256;
state out: u256;

op see(k: bytes32, j: bytes32) {
    out = bal[k];
    out = bal[j];
}

node account t_acct;
node slot bal = 3;
node ghost out;
node abi_group bytes_twice;
node abi see = 0x55555555 arg k bytes t_key arg j bytes t_key;
