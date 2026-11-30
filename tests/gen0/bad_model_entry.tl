// gen0 must reject: a model cell that an entry's op writes.

ledger model_entry;

state n: u256;
state hold: u256;

op bump() {
    if n < 1000 {
        n += 1;
        hold = n;
    }
}

node account t_acct;
node slot n = 2;
node model hold;
node entry bump;
