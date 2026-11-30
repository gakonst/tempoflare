// gen0 must reject: "node fresh OP CELL" whose cell is not packed (its
// P_pforget forgets a packed word).

ledger fresh_cell;

state n: u256;
state p: u256;

op bump() {
    let m = n;
    if m < 1000 {
        p = m;
    }
}

node account t_acct;
node slot n = 2;
node slot p = 3 field 24 8;
node entry bump;
node fresh bump n;
