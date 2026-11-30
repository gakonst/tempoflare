// gen0 unit test (tests/gen0/run.sh): an ABI bytes argument decoded by a
// host function ("arg P bytes FN") and a model cell ("node model CELL").
// see's key is the bytes argument: the call checks its offset and length
// (np_arg_bytes) and t_key, the host, turns the bytes into the key or
// reverts. hold is used only by add, which no declaration names, so it is
// a model; selectors past see fall through to t_rest.

ledger bytes_arg;

state bal: map[bytes32] u256;
state hold: u256;
state out: u256;

op see(k: bytes32) {
    out = bal[k];
}

op add(k: bytes32, x: u64) {
    if bal[k] < 1000000 {
        bal[k] += x;
    }
    hold = x;
}

node account t_acct;
node slot bal = 3;
node ghost out;
node model hold;
node abi_group bytes_arg else t_rest;
node abi see = 0x55555555 arg k bytes t_key returns bal(k);
