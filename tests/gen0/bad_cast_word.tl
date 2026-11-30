// gen0 rejects it (tests/gen0/run.sh): an op writes a word that another
// layout's cast field overlaps (a cast word is read only, all its cells).

ledger bad_cast_word;

state lo: map[bytes32] u256;
state hi: map[bytes32] u256;
state out: u256;

op item(key: bytes32) {
    out = hi[key];
}

op put(key: bytes32, v: u64) {
    lo[key] = v;
}

node account t_acct;
node slot lo = 1 field 16 16;
node slot hi = 1 field 8 16 cast;
node ghost out;
node entry item;
node entry put;
