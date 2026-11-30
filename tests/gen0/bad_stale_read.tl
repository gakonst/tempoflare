// gen0 rejects (stale_read): check reads typ[a], then tag[b] of the same
// record word at another key. Without node fresh, gen0's word cache gives
// tag[b] the word typ[a] loaded when a == b, where the reference reads it
// again through its own getter (#677: a compound policy's recipient read
// after its sender's, 100 gas short).

ledger stale;

state typ: map[u64] u256;
state tag: map[u64] u256;
state res: u256;

op set(k: u64, t: u64, g: u64) {
    typ[k] = t;
    tag[k] = g;
}

op check(a: u64, b: u64) {
    if typ[a] == 1 && tag[b] == 0 {
        res = 1;
    }
}

node account t_acct;
node slot typ = 3 field 24 8;
node slot tag = 3 field 16 8;
node slot res = 6;
node pad 3 field 0 16 kept;
node entry set;
node entry check;
