ledger prop_modifies_key;
// Rejected: the op lists balance[to] but also changes balance[from].
const U64_MAX: u256 = 18446744073709551615;
state balance: map[address] u256;
state supply: u256;
invariant supply_bound: supply <= U64_MAX;
invariant conservation: sum(balance) == supply;

op transfer(from: address, to: address, amount: u256)
    modifies balance[to]
{
    require balance[from] >= amount else Insufficient;
    require amount >= 1 else Zero;
    balance[from] -= amount;
    balance[to] += amount;
}
