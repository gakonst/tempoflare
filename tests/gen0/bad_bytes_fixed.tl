// gen0 must reject: a bytes argument that is also fixed (arg k = N).

ledger bytes_fixed;

state bal: map[bytes32] u256;
state out: u256;

op see(k: bytes32) {
    out = bal[k];
}

node account t_acct;
node slot bal = 3;
node ghost out;
node abi_group bytes_fixed;
node abi see = 0x55555555 arg k = 4 arg k bytes t_key;
