// gen0 unit test (tests/gen0/fp.sh): footprints of packed fields and
// account cells. A packed field written makes its word exact (the write
// stores the whole word: the struct store); one only read is read; an
// account cell is slot N of the account its key names.

ledger fp2;

const LIM: u256 = 1000000;

state pa: map[address] u256;
state pb: map[address] u256;
state ext: map[address] u256;
extern theirs: map[address] u256;
state tot: u256;

// a packed field written (exact) and its word's other field read (read)
op pk(who: address, x: u256) {
    require x < LIM else Full;
    require pa[who] < LIM else Full;
    let y = pb[who];
    pa[who] += x;
}

// an account cell written (slot 11 of who's account), another read
op acct(who: address, other: address, x: u256) {
    require x < LIM else Full;
    require theirs[other] < LIM else Full;
    require tot < LIM else Full;
    ext[who] = x;
    tot += 1;
}

node account t_acct;
node slot pa = 7 field 16 16;
node slot pb = 7 field 0 16;
node slot ext = 11 field 4 8 account mut;
node slot theirs = 12 field 24 8 account;
node slot tot = 2;
