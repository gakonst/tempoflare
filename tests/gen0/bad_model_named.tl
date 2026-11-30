// gen0 must reject: a model cell another declaration binds.

ledger model_named;

state n: u256;
state hold: u256;

op bump() {
    if n < 1000 {
        n += 1;
    }
}

node account t_acct;
node slot n = 2;
node model hold;
node ghost hold;
node entry bump;
