ledger prop_ensures_when;
// Rejected: the clause holds only when to != from; without its when it
// fails in the alias case from == to.
const U64_MAX: u256 = 18446744073709551615;
state balance: map[address] u256;
state supply: u256;
invariant supply_bound: supply <= U64_MAX;
invariant conservation: sum(balance) == supply;

op transfer(from: address, to: address, amount: u256)
    ensures balance[to] == old(balance[to]) + amount
{
    require balance[from] >= amount else Insufficient;
    balance[from] -= amount;
    balance[to] += amount;
}
