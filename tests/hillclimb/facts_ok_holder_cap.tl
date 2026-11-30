// hillclimb facts: a per-holder cap on the recipient is a monotone upper
// guard, so balance[to] stays a delta with a cap window (the committer
// checks balance[to] <= HOLDER_CAP - amount); the constant is stated by
// name and compared by value. tlc check accepts the clause.
ledger facts_ok_holder_cap;

const HOLDER_CAP: u256 = 1000000;

state balance: map[address] u256;
state total_supply: u256;

invariant supply_cap: total_supply <= 1000000000;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256)
    facts {
        footprint depth 0: balance[from], balance[to];
        algebra balance[from] delta window amount;
        algebra balance[to] delta cap HOLDER_CAP - amount;
        cost sload 4, sstore 2, keccak 2;
        width balance u64;
    }
{
    require amount <= balance[from] else InsufficientBalance;
    require balance[to] + amount <= HOLDER_CAP else HolderCap;
    balance[from] -= amount;
    balance[to] += amount;
}

op mint(to: address, amount: u256)
    facts {
        footprint depth 0: total_supply, balance[to];
        algebra total_supply delta cap 1000000000 - amount;
        algebra balance[to] delta;
        width total_supply u64;
    }
{
    require amount <= 1000000000 - total_supply else Cap;
    total_supply += amount;
    balance[to] += amount;
}
