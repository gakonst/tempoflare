// gen0 unit test (tests/gen0/fp.sh): footprints (gen0 P_fp_OP, docs/
// HILLCLIMB.md "Implemented: footprint"). Each op exercises one rule of
// the class an (op, cell) pair gets: additive (written only by += and -=,
// read only by monotone requires), its lower and upper windows, exact (a
// write by =, a read in an if, a let, a value, a key or a non-monotone
// require, a packed field written), read, a constant key, a depth-1 key,
// a host-bound cell, and an input with no entries (fp2.tl: packed fields
// and account cells).
// drive_fp.tl checks the flags gen0 prints and fuzzes the module (fz.tl).

ledger fp;

const ROLE: bytes32 = 7;
const LIM: u256 = 1000000;

state bal: map[address] u256;
state allow: map[address][address] u256;
state supply: u256;
state cap: u256;
state roles: map[address][bytes32] u256;
state admin: map[bytes32] bytes32;
state cnt: u256;
state hits: map[address] u256;
state lim: u256;
state mk: map[u64] u256;
state hb: map[address] u256;
state ptr: map[address][address] address;
extern bad: map[address] bool;

invariant cap_bound: cap <= max_u128;
invariant supply_bound: supply <= cap;
invariant conserve: sum(bal) == supply;

// additive bal: a lower window (amount <= bal[from])
op transfer(from: address, to: address, amount: u256) {
    require !bad[to] else Bad;
    require amount <= bal[from] else Low;
    bal[from] -= amount;
    bal[to] += amount;
}

// additive supply with an upper window (amount <= cap - supply); cap read
op mint(to: address, amount: u256) {
    require amount <= cap - supply else Cap;
    supply += amount;
    bal[to] += amount;
}

// a product and a quotient keep the require monotone in bal
op burn2(from: address, x: u256) {
    require x < LIM else Low;
    require x * 2 <= bal[from] else Low;
    require x <= bal[from] / 2 else Low;
    bal[from] -= x;
    supply -= x;
}

// exact allow: an if reads it
op spend(owner: address, spender: address, amount: u256) {
    require amount <= allow[owner][spender] else Low;
    if allow[owner][spender] != max_u256 {
        allow[owner][spender] -= amount;
    }
}

// exact allow: written by =
op approve(owner: address, spender: address, amount: u256) {
    allow[owner][spender] = amount;
}

// cap written by =, supply read in a monotone require (an upper window)
op set_cap(c: u256) {
    require c >= supply else Cap;
    require c <= max_u128 else Cap;
    cap = c;
}

// a constant key
op grant(who: address) {
    require roles[who][ROLE] == 0 else Dup;
    roles[who][ROLE] = 1;
}

// a depth-1 key: roles[who][admin[role]] needs admin[role] first
op promote(who: address, role: bytes32) {
    require roles[who][admin[role]] != 0 else No;
    roles[who][role] = 1;
}

// exact cnt (a let reads it); additive hits (an upper window)
op count(who: address) {
    let c = cnt;
    require c < LIM else Full;
    require hits[who] < LIM else Full;
    cnt = c + 1;
    hits[who] += 1;
}

// exact: an if reads the cell it adds to
op step(x: u256) {
    require x < LIM else Full;
    require lim < LIM else Full;
    if lim >= 5 {
        lim += x;
    }
}

// exact: an equality require
op bump_at(x: u256) {
    require x < LIM else Full;
    require lim != 3 else No;
    require lim < LIM else Full;
    lim += x;
}

// exact: both sides of a require read the cell, one up and one down
op level(a: address, b: address, x: u256) {
    require x < LIM else Full;
    require bal[a] <= bal[b] else No;
    require hits[a] < LIM else Full;
    hits[a] += x;
}

// a u64 key and a host-bound cell (additive)
op misc(k: u64, who: address, x: u256) {
    require x < LIM else Full;
    require hb[who] < LIM else Full;
    mk[k] = x;
    hb[who] += x;
}

// a key that is a value read from another key's cell (depth 1) beside one
// with no key read
op relay(who: address) {
    require cnt < 4294967296 else Full;
    require mk[cnt] < LIM else Full;
    require hits[who] < LIM else Full;
    mk[cnt] += 1;
    hits[who] += 1;
}

// a key that is a map2 cell's value (a key node, depth 1)
op deep(a: address, b: address) {
    require hits[ptr[a][b]] < LIM else Full;
    hits[ptr[a][b]] += 1;
}

node account t_acct;
node slot bal = 9;
node slot allow = 10;
node slot supply = 8;
node slot cap = 13;
node slot roles = 0;
node slot admin = 1;
node slot cnt = 2;
node slot hits = 3;
node slot lim = 4;
node slot mk = 5;
node slot hb = 6 host t_ld t_st;
node slot ptr = 11;
node input bad host t_bad;
