// Mutant for the tl0 DST's supply rule (tests/dst.rs: mint, burn and
// burn_at must succeed in >= 5% of their calls): tip20_core whose mint
// only succeeds when two rarely set flags hold, so the DST must report it as vacuous.

ledger dst_supply_rare;

state balance: map[address] u256;
state allowance: map[address][address] u256;
state total_supply: u256;
state supply_cap: u256;

// Recipient::validate: the target is zero or carries the TIP-20 prefix.
extern invalid_recipient: map[address] bool;
// Drawn true for 1 in 8 addresses each (tests/dst.rs negative()).
extern reserved_a: map[address] bool;
extern reserved_b: map[address] bool;

invariant cap_bound: supply_cap <= max_u128;
invariant supply_bound: total_supply <= supply_cap;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256) {
    require !invalid_recipient[to] else InvalidRecipient;
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}

op mint(to: address, amount: u256) {
    require !invalid_recipient[to] else InvalidRecipient;
    require reserved_a[to] else Rare;
    require reserved_b[to] else Rare;
    require amount <= max_u256 - total_supply else UnderOverflow;
    require amount <= supply_cap - total_supply else SupplyCapExceeded;
    total_supply += amount;
    balance[to] += amount;
}

op burn(from: address, amount: u256) {
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    total_supply -= amount;
}

op approve(owner: address, spender: address, amount: u256) {
    allowance[owner][spender] = amount;
}

op transfer_from(spender: address, from: address, to: address, amount: u256) {
    require !invalid_recipient[to] else InvalidRecipient;
    require amount <= allowance[from][spender] else InsufficientAllowance;
    require amount <= balance[from] else InsufficientBalance;
    if allowance[from][spender] != max_u256 {
        allowance[from][spender] -= amount;
    }
    balance[from] -= amount;
    balance[to] += amount;
}

op set_supply_cap(cap: u256) {
    require cap >= total_supply else InvalidSupplyCap;
    require cap <= max_u128 else SupplyCapExceeded;
    supply_cap = cap;
}
