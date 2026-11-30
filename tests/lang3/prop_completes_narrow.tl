ledger prop_completes_narrow;
// Rejected: the require narrows <= to <, so a mint that reaches the cap
// exactly reverts (an oracle mutant class: a valid call reverts).
const U64_MAX: u256 = 18446744073709551615;
state balance: map[address] u256;
state supply: u256;
state cap: u256;

invariant supply_bound: supply <= U64_MAX;
invariant cap_bound: cap <= U64_MAX;
invariant conservation: sum(balance) == supply;

op mint(to: address, amount: u256)
    completes when amount <= U64_MAX && supply + amount <= cap
{
    require amount <= U64_MAX else CapExceeded;
    require supply + amount < cap else CapExceeded;
    supply += amount;
    balance[to] += amount;
}
