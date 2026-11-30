ledger prop_completes;
// Accepted: completes [when P] (docs/PROPERTIES.md): on every path where P
// held in the pre-state, every require holds, so the op does not revert.
// A require that narrows what the reference allows fails (prop_completes_narrow).
const U64_MAX: u256 = 18446744073709551615;
state balance: map[address] u256;
state supply: u256;
state paused: bool;
state cap: u256;

invariant supply_bound: supply <= U64_MAX;
invariant cap_bound: cap <= U64_MAX;
invariant conservation: sum(balance) == supply;

op transfer(from: address, to: address, amount: u256)
    completes when !paused && balance[from] >= amount
{
    require !paused else Paused;
    require balance[from] >= amount else Insufficient;
    balance[from] -= amount;
    balance[to] += amount;
}

// The bound the reference allows: supply + amount up to the cap, inclusive.
op mint(to: address, amount: u256)
    completes when amount <= U64_MAX && supply + amount <= cap
{
    require amount <= U64_MAX else CapExceeded;
    require supply + amount <= cap else CapExceeded;
    supply += amount;
    balance[to] += amount;
}

op pause()
    completes
{
    paused = true;
}
