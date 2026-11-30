// gen0 rejects it (tests/gen0/run.sh): a pad on a word no packed cell
// holds (bal is a field alone in its word, read whole and checked).

ledger bad_pad_single;

state bal: map[address] u256;
state out: u256;

op get_bal(a: address) {
    out = bal[a];
}

op set_bal(a: address, x: u64) {
    bal[a] = x;
}

node account t_acct;
node slot bal = 1 field 24 8;
node pad 1 field 0 24 kept;
node ghost out;
node abi_group bad_pad_single;
node abi get_bal = 0x11111111 returns out;
node abi set_bal = 0x22222222;
