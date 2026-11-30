// Native unit fixture registered in tests/gen0/run.sh.
// Isolate the canonical migration shape, including explicit reserved bytes
// (unlike acct_write/input_host). Generate with prefix tlm; use the common
// stub.tl + drive_migrate_batch.tl. This is NOT the real pc_abi fork oracle.
ledger migrate_batch;
extern factory: map[address] bool;
state legacy: map[address] u256;
state policy: map[address] u256;
state bound: map[address] bool;
state reserved: map[address] u256;
state count: u256;

op migrate(sender: address, tokens: address[524288]) {
    count = 0;
    for token in tokens {
        if factory[token] {
            if !bound[token] {
                policy[token] = legacy[token];
                bound[token] = true;
                reserved[token] = 0;
                legacy[token] = 0;
                count += 1;
            }
        }
    }
}

// The token's setter also stores the WHOLE registry binding word. Unlike
// migration, it must leave the token's legacy policy field untouched.
op set_policy(token: address, policy_id: u64) {
    policy[token] = policy_id;
    bound[token] = true;
    reserved[token] = 0;
}

node account t_acct;
node input factory host t_factory metered;
node slot legacy = 7 field 4 8 account mut;
node slot policy = 4 field 24 8;
node slot bound = 4 field 23 1;
node slot reserved = 4 field 0 23;
node ghost count;
node entry set_policy metered;
node abi_group migrate_batch;
node abi migrate = 0xa783dc99 caller sender mut returns count;
