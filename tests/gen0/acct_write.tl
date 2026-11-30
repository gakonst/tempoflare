// account mut is deliberately a distinct binding from read-only account.
// This op is the storage half of one TIP-403 migration iteration: a
// binding store is flushed before a fresh legacy read-modify-write.
ledger acct_write;

state legacy: map[address] u256;
state policy: map[address] u256;
state bound: map[address] bool;

op move(token: address) {
    if !bound[token] {
        policy[token] = legacy[token];
        bound[token] = true;
        legacy[token] = 0;
    }
}

// A later token in the same entry must make no metered calls after an
// earlier token's I/O failure. This is not the migration's batch/count op.
op move_pair(first: address, second: address) {
    if !bound[first] {
        policy[first] = legacy[first];
        bound[first] = true;
        legacy[first] = 0;
    }
    if !bound[second] {
        policy[second] = legacy[second];
        bound[second] = true;
        legacy[second] = 0;
    }
}

node account t_acct;
node slot legacy = 7 field 4 8 account mut;
node slot policy = 4 field 24 8;
node slot bound = 4 field 23 1;
node pad 4 field 0 23 kept;
node entry move metered;
node entry move_pair metered;
// bound[second] after bound[first]: the same word when first == second
// (gen0 error[stale_read] without it).
node fresh move_pair bound;
node abi_group acct_write;
