// gen0 rejects (revert_let): the let is set in one branch of an if and the
// require of TooBig follows the if, so a path reaches it without the let.

ledger revert_let_branch;

state out: u256;

op check(x: u64) {
    if x >= 50 {
        let d = x + 7;
        require x != 70 else Odd;
    }
    require x < 100 else TooBig;
    out = x;
}

node account t_acct;
node ghost out;
node revert TooBig = 0xaabbccdd (let d);
node revert Odd = 0x11223344;
node abi_group revert_let_branch;
node abi check = 0x0badf00d arg x uint64 returns out;
