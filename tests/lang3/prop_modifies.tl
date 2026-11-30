ledger prop_modifies;
// Rejected: transfer charges a fee to treasury, which its modifies clause
// does not list.
const U64_MAX: u256 = 18446744073709551615;
state balance: map[address] u256;
state treasury: u256;
state supply: u256;
invariant supply_bound: supply <= U64_MAX;
invariant conservation: sum(balance) + treasury == supply;

op transfer(from: address, to: address, amount: u256)
    modifies balance[from], balance[to]
{
    require balance[from] >= amount else Insufficient;
    require amount >= 1 else Dust;
    balance[from] -= amount;
    balance[to] += amount - 1;
    treasury += 1;
}
