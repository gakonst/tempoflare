// sugar (tl-ledger): a facts clause the op breaks is reported the same
// way in both forms (error[facts] at the op's line: the clause is there).
ledger sugar_facts_reject;

state balance: map[address] u256;
state total_supply: u256;

invariant conserve: sum(balance) == total_supply;

#[facts {
    algebra balance[to] delta;
}]
fn transfer(from: address, to: address, amount: u256) {
    require!(amount <= balance[from], InsufficientBalance);
    require!(balance[to] != 7, Seven);
    balance[from] -= amount;
    balance[to] += amount;
}
