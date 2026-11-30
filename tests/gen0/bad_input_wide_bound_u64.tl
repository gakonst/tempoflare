// gen0 must reject (tests/gen0/run.sh): the u64 bound on an extern that is already a u64.

ledger bad_in;

state verdict: u256;

extern v_of: map[u64] u64;

op check(k: u64) {
    verdict = 0;
    if v_of[k] > 0 {
        verdict = 1;
    }
}

node account t_acct;
node ghost verdict;
node input v_of u64;
node entry check;
