// gen0 must reject: "arg P bytes" without its host function.

ledger bytes_nohost;

state bal: map[bytes32] u256;
state out: u256;

op see(k: bytes32) {
    out = bal[k];
}

node account t_acct;
node slot bal = 3;
node ghost out;
node abi_group bytes_nohost;
node abi see = 0x55555555 arg k bytes;
