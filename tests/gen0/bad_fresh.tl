// gen0 must reject: "node fresh" in a program with no packed cell (its
// P_pfresh forgets packed words, so there must be some).

ledger fresh;

state n: u256;

op bump() {
    if n < 1000 {
        n += 1;
    }
}

node account t_acct;
node slot n = 2;
node entry bump;
node fresh bump;
