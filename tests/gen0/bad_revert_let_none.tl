// gen0 rejects (revert_let): op other reverts with TooBig but has no let d.

ledger revert_let_none;

state out: u256;

op check(x: u64) {
    let d = x + 7;
    require x < 100 else TooBig;
    out = d;
}

op other(x: u64) {
    require x < 10 else TooBig;
    out = x;
}

node account t_acct;
node ghost out;
node revert TooBig = 0xaabbccdd (let d);
node abi_group revert_let_none;
node abi check = 0x0badf00d arg x uint64 returns out;
node abi other = 0x0badf00e arg x uint64 returns out;
