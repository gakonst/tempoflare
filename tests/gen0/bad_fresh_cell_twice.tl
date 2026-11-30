// gen0 must reject: two "node fresh OP CELL" declarations for one op (at
// most one cell per op).

ledger fresh_cell2;

state n: u256;
state p: u256;

op bump() {
    let m = n;
    let q = p;
    if m < 1000 && q < 1000 {
        p = m;
    }
}

node account t_acct;
node slot n = 3 field 16 8;
node slot p = 3 field 24 8;
node entry bump;
node fresh bump n;
node fresh bump p;
