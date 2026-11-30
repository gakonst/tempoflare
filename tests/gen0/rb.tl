// gen0 unit test (tests/gen0/run.sh): a rollback op (lang3) writes, then
// reverts: the module returns the revert after metering every write it did
// (the node's frame journal rolls them back, as the reference's does).

ledger rb;

state cnt: u256;
state mem: map[address] u256;

invariant cnt_bound: cnt <= 1000;

op add(sender: address, tag: u64, xs: address[524288]) rollback {
    require cnt < 1000 else Full;
    cnt += 1;
    for x in xs {
        mem[x] = tag;
        require tag < 9 else Bad;
    }
}

op set(sender: address, tag: u64) rollback {
    cnt = 5;
    require tag < 9 else Bad;
}

node account t_acct;
node slot cnt = 2;
node slot mem = 4;
node abi_group rb;
node abi add = 0x55555555 caller sender;
node abi set = 0x66666666 caller sender;
node revert Bad = 0x77777777;
node revert Full = 0x88888888;
