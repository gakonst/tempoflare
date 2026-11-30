// gen0 rejects (revert_let): the require of TooBig comes before its let,
// so the let holds no value of this call where the op reverts.

ledger revert_let_order;

state out: u256;

op check(x: u64) {
    require x < 100 else TooBig;
    let d = x + 7;
    out = d;
}

node account t_acct;
node ghost out;
node revert TooBig = 0xaabbccdd (let d);
node abi_group revert_let_order;
node abi check = 0x0badf00d arg x uint64 returns out;
