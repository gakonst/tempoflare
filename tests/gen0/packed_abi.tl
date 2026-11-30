// gen0 unit test (tests/gen0/run.sh): packed cells behind the abi. A view
// and a read of a packed map cell, a metered entry, and a call returning a
// struct of packed cells keyed by its argument (the reference's
// PolicyData-style getter), and a second selector for make with k fixed
// (arg k = 4, one calldata word fewer); its module is checked against packed_abi.want.

ledger packed_abi;

state kind: map[u64] u256;
state owner: map[u64] address;
state bal: map[address] u256;
state tag: map[address] u256;

op make(sender: address, id: u64, k: u64) {
    require id < 1000 else Unknown;
    require k < 256 else Unknown;
    kind[id] = k;
    owner[id] = sender;
}

op data(id: u64) {
    require kind[id] != 0 else Unknown;
    require owner[id] != 0 else Unknown;
}

op credit(a: address, x: u64) {
    if bal[a] < 1000000 {
        bal[a] += x;
        tag[a] = 1;
    }
}

node account t_acct;
node slot kind = 5 field 31 1;
node slot owner = 5 field 11 20;
node slot bal = 6 field 24 8;
node slot tag = 6 field 23 1;
node pad 5 field 0 11 kept;
node pad 6 field 0 23 kept;
node abi_group packed_abi;
node abi make = 0x11111111 caller sender;
node abi make = 0x44444444 caller sender arg k = 4;
node abi data = 0x22222222 returns kind(id) owner(id);
node view bal = 0x33333333;
node read bal;
node entry credit metered;
