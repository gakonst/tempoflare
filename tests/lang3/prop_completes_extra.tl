ledger prop_completes_extra;
// Rejected: an extra require the reference does not have (a nonzero
// amount) reverts a call the clause says completes.
state balance: map[address] u256;
state supply: u256;
invariant conservation: sum(balance) == supply;

op transfer(from: address, to: address, amount: u256)
    completes when balance[from] >= amount
{
    require balance[from] >= amount else Insufficient;
    require amount >= 1 else ZeroAmount;
    balance[from] -= amount;
    balance[to] += amount;
}
