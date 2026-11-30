// gen0 rejects it (tests/gen0/run.sh): a cast cell (another layout's
// read-only view of a word other cells hold) that an op writes.

ledger bad_cast_write;

state w0: map[bytes32] u256;
state k0: map[bytes32] bytes32;
state out: u256;

op item(key: bytes32) {
    out = w0[key];
}

op put(key: bytes32, v: bytes32) {
    k0[key] = v;
}

node account t_acct;
node slot w0 = 1;
node slot k0 = 1 cast;
node ghost out;
node entry item;
node entry put;
