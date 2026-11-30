// hillclimb facts: a stated width the invariants do not give. The cap is
// u128, so balances fit u128 (cap_bound, supply_bound, conserve) but not
// u64: transfer's credit is the first write the checker meets that is not
// proven to fit. Expect error[facts] naming that write; the u128 claim on
// total_supply holds.
ledger facts_reject_width;

state balance: map[address] u256;
state total_supply: u256;
state supply_cap: u256;

invariant cap_bound: supply_cap <= max_u128;
invariant supply_bound: total_supply <= supply_cap;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256)
    facts {
        width balance u64;
        width total_supply u128;
    }
{
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}

op mint(to: address, amount: u256) {
    require amount <= supply_cap - total_supply else SupplyCapExceeded;
    total_supply += amount;
    balance[to] += amount;
}

op set_supply_cap(cap: u256) {
    require cap >= total_supply else InvalidSupplyCap;
    require cap <= max_u128 else SupplyCapExceeded;
    supply_cap = cap;
}
