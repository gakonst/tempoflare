// gen0 must reject (tests/gen0/run.sh): a plain input of a u256 extern; its var would be a u64, so the
// module would read the host's value from its low 8 bytes.

ledger bad_in;

state verdict: u256;

extern v_of: map[u64] u256;

op check(k: u64) {
    verdict = 0;
    if v_of[k] > 0 {
        verdict = 1;
    }
}

node account t_acct;
node ghost verdict;
node input v_of;
node entry check;
