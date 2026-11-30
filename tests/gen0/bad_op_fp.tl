// gen0 rejects it (tests/gen0/run.sh): an op named fp_move in a node-bound
// program, whose module names op move's footprint function P_fp_move.

ledger bad_op_fp;

state n: map[address] u256;

op move(a: address) {
    n[a] = 1;
}

op fp_move(a: address) {
    n[a] = 2;
}

node account t_acct;
node slot n = 2;
