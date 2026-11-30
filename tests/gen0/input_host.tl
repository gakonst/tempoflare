// Source-only fixture candidate, not a canonical TIP-403 implementation.
// The fallible factory check precedes the mutable-account migration.
ledger input_host;
extern factory: map[address] bool;
extern virtual: map[address] bool;
state legacy: map[address] u256;
state policy: map[address] u256;
state bound: map[address] bool;

op install(token: address) {
    require factory[token] else NotToken;
    if !bound[token] {
        policy[token] = legacy[token];
        bound[token] = true;
        legacy[token] = 0;
    }
}

// Even when the ledger continues with false after an NP failure, no
// later account load or storage effect may run.
op pair(first: address, second: address) {
    if factory[first] {
        policy[first] = legacy[first];
        bound[first] = true;
        legacy[first] = 0;
    }
    if factory[second] {
        policy[second] = legacy[second];
        bound[second] = true;
        legacy[second] = 0;
    }
}

// Pending packed writes must flush BEFORE code lookup. The stub has no
// journal: earlier successful writes remain visible on a later failure.
op ordered(token: address) rollback {
    bound[token] = true;
    require factory[token] else NotToken;
    policy[token] = 9;
}

// Old scalar host input can coexist, with its original FN(k0) value ABI.
op scalar(token: address) {
    if virtual[token] { policy[token] = 7; }
}

node account t_acct;
node input factory host t_factory metered;
node input virtual host t_virtual;
node slot legacy = 7 field 4 8 account mut;
node slot policy = 4 field 24 8;
node slot bound = 4 field 23 1;
node pad 4 field 0 23 kept;
node entry install metered;
node entry pair metered;
node entry ordered metered;
node entry scalar metered;
node abi_group input_host;
node revert NotToken = 0x12345678;
