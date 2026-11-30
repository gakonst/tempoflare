// gen0 unit test (tests/gen0/run.sh): stale reads (#677). check reads
// typ[a], then tag[b] of the same record word: with node fresh check tag,
// the read at a new key reloads the word, so when a == b it is loaded twice
// (as the reference's two getters), and same reads typ[a] and tag[a] at one
// key, which share it (one struct read).

ledger stale_ok;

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
    } else {
        res = 2;
    }
}

op same(a: u64) {
    if typ[a] == 1 && tag[a] == 0 {
        res = 1;
    } else {
        res = 2;
    }
}

node account t_acct;
node slot typ = 3 field 24 8;
node slot tag = 3 field 16 8;
node slot res = 6;
node pad 3 field 0 16 kept;
node entry set;
node entry check;
node entry same;
node fresh check tag;
