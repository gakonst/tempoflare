// gen0 must reject (tests/gen0/run.sh): the u64 bound on an address extern,
// which the host sets whole.

ledger bad_in;

state verdict: u256;

extern owner_of: map[u64] address;

op check(sender: address, k: u64) {
    verdict = 0;
    if sender == owner_of[k] {
        verdict = 1;
    }
}

node account t_acct;
node ghost verdict;
node input owner_of u64;
node entry check;
