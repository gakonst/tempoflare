// gen0 unit test (tests/gen0/run.sh): more than four ghost cells (ghosts
// 4..7 live in a buffer of their own, var P_gx), as tip20_node.tl's
// changeTransferPolicyId beside approve's: six ghosts, a hook on the fifth,
// the sixth an event's "when" and data, and all but the hooked one
// returned as words, so no two share a word.

ledger ghost6;

state bal: map[address] u256;
state a: u256;
state b: u256;
state c: u256;
state d: u256;
state h: u256;
state e: u256;

op set(sender: address, v: u64) {
    a = 1;
    b = 2;
    c = 3;
    d = 4;
    h = v;
    bal[sender] = v;
    if v == 7 {
        e = 0;
    } else {
        e = 1;
    }
}

node account t_acct;
node slot bal = 3;
node ghost a;
node ghost b;
node ghost c;
node ghost d;
node ghost h;
node ghost e;
node abi_group ghost6;
node abi set = 0x66666666 caller sender arg v uint64 mut returns a b c d e;
node hook set h host t_h;
node event set = 0x4444444444444444444444444444444444444444444444444444444444444444 (sender) e when e 1;
