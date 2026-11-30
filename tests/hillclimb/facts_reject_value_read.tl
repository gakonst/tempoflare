// hillclimb facts: putting a value read of balance[to] into transfer
// breaks its stated delta (docs/HILLCLIMB.md 3.2; hillclimb/examples/
// tip20_facts.tl). The read counts new holders: balance[to] becomes exact,
// and so does balance[from] (in the alias case from == to the read is of
// the same cell). Expect error[facts] on both algebra lines.
ledger facts_reject_value_read;

state balance: map[address] u256;
state total_supply: u256;
state holders: u256;
extern invalid_recipient: map[address] bool;

invariant supply_cap: total_supply <= 1000000000;
invariant conserve: sum(balance) == total_supply;
invariant holders_cap: holders <= 1000000000;

op transfer(from: address, to: address, amount: u256)
    facts {
        footprint depth 0: balance[from], balance[to], invalid_recipient[to], holders;
        algebra balance[from] delta window amount;
        algebra balance[to] delta;
    }
{
    require !invalid_recipient[to] else InvalidRecipient;
    require amount <= balance[from] else InsufficientBalance;
    require holders < 1000000000 else TooMany;
    if balance[to] == 0 {
        holders += 1;
    }
    balance[from] -= amount;
    balance[to] += amount;
}
