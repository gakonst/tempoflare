// gen0 unit test (tests/gen0/run.sh): a revert whose argument is computed
// ("node revert ERR = SEL (let NAME)"), as the DEX's priceToTick reverts
// TickOutOfBounds with (price as i32 - 100000) as i16: the require's
// failing branch copies the let, and the abi branch returns it as the
// error's argument word. Odd's let is set inside the branch of its require.

ledger revert_let;

state out: u256;

op check(x: u64) {
    let d = x + 7;
    require x < 100 else TooBig;
    if x >= 50 {
        let h = x * 2;
        require x != 60 else Odd;
    }
    out = d;
}

node account t_acct;
node ghost out;
node revert TooBig = 0xaabbccdd (let d);
node revert Odd = 0x11223344 (let h);
node abi_group revert_let;
node abi check = 0x0badf00d arg x uint64 returns out;
