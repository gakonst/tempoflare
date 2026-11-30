// hillclimb facts and alias cases: the value read of balance[to] sits in
// the branch where from != to, but balance[from]'s guard and debit come
// first; in the case from == to the branch is dead (check.tl's alias case
// proves the condition false), so the read never reaches balance[from],
// which stays a delta. balance[to] is exact (its value is read). The
// regex prototype (hillclimb/derive.py) calls both exact.
ledger facts_ok_alias;

state balance: map[address] u256;
state total_supply: u256;
state holders: u256;

invariant supply_cap: total_supply <= 1000000000;
invariant conserve: sum(balance) == total_supply;
invariant holders_cap: holders <= 1000000000;

op transfer(from: address, to: address, amount: u256)
    facts {
        footprint depth 0: balance[from], balance[to], holders;
        algebra balance[from] delta window amount;
        algebra balance[to] exact;
        algebra holders delta cap 999999999;
    }
{
    require amount <= balance[from] else InsufficientBalance;
    require holders < 1000000000 else TooMany;
    if from != to {
        if balance[to] == 0 {
            holders += 1;
        }
    }
    balance[from] -= amount;
    balance[to] += amount;
}

// A branch every alias case proves dead (from == to after from != to was
// required) is not in the footprint: holders is never reached here.
op note(from: address, to: address)
    facts {
        footprint depth 0: balance[from];
        algebra balance[from] read;
        cost sload 1, sstore 0, keccak 1;
    }
{
    require from != to else SelfNote;
    require balance[from] > 0 else Empty;
    if from == to {
        holders = 0;
    }
}
