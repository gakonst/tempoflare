// gen0 unit test (tests/gen0/run.sh): an event's "when G N" on a ghost the
// op set, as the fee manager's setUserToken logs only when it wrote (from
// T3 a token equal to the stored one is neither written nor logged).

ledger ev_ghost;

state val: map[address] u256;
state changed: u256;

op set(sender: address, v: u64) {
    if val[sender] == v {
        changed = 0;
    } else {
        val[sender] = v;
        changed = 1;
    }
}

node account t_acct;
node slot val = 4;
node ghost changed;
node abi_group ev_ghost;
node abi set = 0x55555555 caller sender arg v uint64;
node event set = 0x4444444444444444444444444444444444444444444444444444444444444444 (sender) v when changed 1;
