// lang2 forms the frozen Rust differentials pinned (opaque map2 values,
// map[address] bytes32, u128 params, 16 key terms per op) are on for every
// program; the optional lang2 marker after the ledger name is a no-op.
ledger gate lang2;

const C0: u64 = 0;
const C1: u64 = 1;
const C2: u64 = 2;
const C3: u64 = 3;
const C4: u64 = 4;
const C5: u64 = 5;
const C6: u64 = 6;
const C7: u64 = 7;
const C8: u64 = 8;

state pool_id: map[address][address] bytes32;
state owner_of: map[u64][u64] address;
state commit: map[address] bytes32;
state reserve: map[address] u128;
state m: map[u64] u256;

op set_pool(a: address, b: address, id: bytes32) {
    require id != 0 else Zero;
    require pool_id[a][b] == 0 else Exists;
    pool_id[a][b] = id;
    commit[a] = pool_id[a][b];
}

op deposit(who: address, amount: u128) {
    require amount <= max_u128 - reserve[who] else Overflow;
    reserve[who] += amount;
}

op many() {
    m[C0] = 1; m[C1] = 1; m[C2] = 1; m[C3] = 1; m[C4] = 1;
    m[C5] = 1; m[C6] = 1; m[C7] = 1; m[C8] = 1;
}
