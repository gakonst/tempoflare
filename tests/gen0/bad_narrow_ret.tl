// gen0 must reject: a whole-word numeric cell published as a u64 (an abi's
// single return, np_ret64), its high bytes dropped where the reference's
// u64::from_word reverts with Panic(0x11) (the shape of NonceManager's
// getNonce before "checked 8"; tempolang#673 fixed StorageCredits'
// balanceOf by hand). Declare "node slot bal = 1 checked 8;".

ledger bad_narrow_ret;

state bal: map[address] u256;
state out: u256;

op get_bal(a: address) {
    out = bal[a];
}

node account t_acct;
node slot bal = 1;
node ghost out;
node abi_group bad_narrow_ret;
node abi get_bal = 0x11111111 returns out;
