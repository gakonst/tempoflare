// gen0 must reject: a model cell that a bound op reads.

ledger model_reached;

state bal: map[bytes32] u256;
state hold: u256;
state out: u256;

op see(k: bytes32) {
    out = hold;
    out = bal[k];
}

node account t_acct;
node slot bal = 3;
node ghost out;
node model hold;
node abi_group model_reached;
node abi see = 0x55555555 arg k bytes t_key;
