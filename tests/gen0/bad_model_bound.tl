// gen0 must reject: a model cell bound twice ("node model" after a slot).

ledger model_bound;

state n: u256;
state hold: u256;

op bump() {
    if n < 1000 {
        n += 1;
    }
}

node account t_acct;
node slot n = 2;
node slot hold = 3;
node model hold;
node entry bump;
