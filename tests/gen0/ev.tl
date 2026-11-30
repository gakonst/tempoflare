// gen0 unit test (tests/gen0/run.sh): several event declarations of one op
// behind the abi, emitted in declaration order after it succeeds: "each XS"
// one log per element of the array parameter XS (XS naming the element),
// "when P N" only when parameter P is N, and data words that are a constant
// or a ghost the op set.

ledger ev;

state cnt: u256;
state mem: map[address] u256;
state made: u256;

invariant cnt_bound: cnt <= 1000;

op add(sender: address, kind: u256, tag: u64, xs: address[524288]) {
    require kind <= 1 else Bad;
    require cnt < 1000 else Full;
    cnt += 1;
    made = cnt;
    for x in xs {
        mem[x] = tag;
    }
}

node account t_acct;
node slot cnt = 2;
node slot mem = 4;
node ghost made;
node abi_group ev;
node abi add = 0x55555555 caller sender;
node revert Bad = 0x77777777;
node revert Full = 0x88888888;
node event add = 0x1111111111111111111111111111111111111111111111111111111111111111 (sender, xs) tag each xs when kind 0;
node event add = 0x2222222222222222222222222222222222222222222222222222222222222222 (xs, sender) 1 when kind 1 each xs;
node event add = 0x3333333333333333333333333333333333333333333333333333333333333333 (made, sender) kind, made, 5;
