// gen0 unit test (tests/gen0/run.sh): an if's condition reads the scalar n
// once and its branches reuse that word (the inner if's condition, the
// key and n + 1),
// as the reference reads a getter into a local (TIP-403's
// createCompoundPolicy), until a write to n.

ledger cond;

const TWO: u64 = 2;

state n: u256;
state rec: map[u64] u256;
// a packed cell, so the entry can run metered (its abi_group gives the
// entry's P_rev)
state pad: u256;

op bump(k: u64) {
    if n < TWO {
        n = 3;
        rec[TWO] = k;
    } else if n < 200 {
        rec[n] = k;
        n = n + 1;
    }
}

node account t_acct;
node slot n = 2;
node slot rec = 3;
node slot pad = 4 field 30 1;
node pad 4 field 0 30 kept;
node pad 4 field 31 1 kept;
node entry bump metered;
node abi_group cond;
