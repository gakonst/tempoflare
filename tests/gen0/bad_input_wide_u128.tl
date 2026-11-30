// gen0 must reject (tests/gen0/run.sh): a plain input of a u128 extern, wider than its u64 var.

ledger bad_in;

state verdict: u256;

extern v_of: map[u64] u128;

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
