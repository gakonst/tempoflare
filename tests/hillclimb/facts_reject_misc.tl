// hillclimb facts: the other ways a clause fails. A cell the footprint
// does not list, a window that is not the guard's, a delta that is exact
// (written with =), a delta that is only read but by value (a value read
// commutes with no write of the cell), a cost below the worst path, an algebra fact on a cell
// the op never touches, a width on a bool, and facts that do not parse.
// Expect one error[facts] per line marked below.
ledger facts_reject_misc;

state balance: map[address] u256;
state total_supply: u256;
state frozen: bool;
state last: map[address] u256;

invariant supply_cap: total_supply <= 1000000000;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256)
    facts {
        footprint depth 0: balance[from], balance[to];
        algebra balance[from] delta window amount + 1;
        algebra last[to] delta;
        algebra frozen delta;
        cost sload 2, sstore 9, keccak 3;
        algebra balance[amount] read;
        width frozen u64;
        footprint depth: balance[from];
        speed 9000;
        algebra balance[to] commutes;
    }
{
    require !frozen else Frozen;
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
    last[to] = amount;
}
