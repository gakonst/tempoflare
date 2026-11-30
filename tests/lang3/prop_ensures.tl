ledger prop_ensures;
// Accepted: two-state postconditions (docs/PROPERTIES.md) on every path
// that completes, with old() the pre-state, a when condition read in the
// pre-state, and modifies clauses naming the cells each op may change.
const U64_MAX: u256 = 18446744073709551615;

state nonces: map[address][bytes32] u256;
state balance: map[address] u256;
state supply: u256;
state owner: address;
state paused: bool;
state out: u256;

invariant supply_bound: supply <= U64_MAX;
invariant conservation: sum(balance) == supply;

op increment_nonce(account: address, key: bytes32)
    modifies nonces[account][key]
    ensures nonces[account][key] == old(nonces[account][key]) + 1
{
    require key != 0 else InvalidNonceKey;
    require nonces[account][key] < U64_MAX else NonceOverflow;
    nonces[account][key] += 1;
}

// from == to is its own alias case: both clauses hold there too.
op transfer(from: address, to: address, amount: u256)
    modifies balance[from], balance[to]
    ensures balance[from] + balance[to] == old(balance[from]) + old(balance[to])
    ensures balance[to] == old(balance[to]) + amount when from != to
    ensures balance[to] == old(balance[to]) when from == to
{
    require !paused else Paused;
    require balance[from] >= amount else Insufficient;
    balance[from] -= amount;
    balance[to] += amount;
}

op mint(sender: address, to: address, amount: u256)
    modifies balance[to], supply
    ensures supply == old(supply) + amount && supply >= old(supply)
    ensures balance[to] == old(balance[to]) + amount
{
    require sender == owner else Unauthorized;
    require amount <= U64_MAX else CapExceeded;
    require supply + amount <= U64_MAX else CapExceeded;
    supply += amount;
    balance[to] += amount;
}

// A write that leaves a cell as it was is no change.
op touch(a: address)
    modifies out
    ensures out == balance[a]
{
    balance[a] = balance[a];
    out = balance[a];
}

// Bool cells: a flag, old() of a flag, and a when condition on a parameter.
op set_paused(sender: address, p: u64)
    modifies paused
    ensures paused when p >= 1
    ensures !paused when p == 0 && !old(paused)
    ensures paused when p == 0 && old(paused)
{
    require sender == owner else Unauthorized;
    if p >= 1 {
        paused = true;
    }
}

// Every map key: modifies balance lists them all.
op burn_all(a: address, b: address)
    modifies balance, supply
    ensures supply <= old(supply)
{
    supply -= balance[a];
    balance[a] = 0;
    if a != b {
        supply -= balance[b];
        balance[b] = 0;
    }
}
