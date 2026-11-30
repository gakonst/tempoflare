// gen0 must reject: "arg P bytes FN" on a parameter that is not bytes32.

ledger bytes_type;

state bal: map[u64] u256;

op see(k: u64) {
    require bal[k] < 1000000 else Unknown;
}

node account t_acct;
node slot bal = 3;
node abi_group bytes_type;
node abi see = 0x55555555 arg k bytes t_key;
