// gen0 unit test (tests/gen0/run.sh): lang3 for loops over an array
// parameter decoded from calldata (an ABI address[]): a loop of checks
// before the first write, then a loop that writes, one element at a time.

ledger arr;

state cnt: u256;
state blocked: map[address] bool;
state mem: map[address] u256;

invariant cnt_bound: cnt <= 1000;

op add(sender: address, tag: u64, xs: address[524288]) {
    for x in xs {
        require !blocked[x] else Blocked;
    }
    require cnt < 1000 else Full;
    cnt += 1;
    for x in xs {
        mem[x] = tag;
    }
}

op block(a: address) {
    blocked[a] = true;
}

node account t_acct;
node slot cnt = 2;
node slot blocked = 3;
node slot mem = 4;
node abi_group arr;
node abi add = 0x55555555 caller sender;
node abi block = 0x66666666;
node revert Blocked = 0x77777777;
node revert Full = 0x88888888;
