// sugar (tl-ledger): a facts clause the op breaks is reported the same
// way in both forms (error[facts] at the op's line: the clause is there).
ledger sugar_facts_reject;

state balance: map[address] u256;
state total_supply: u256;

invariant conserve: sum(balance) == total_supply;




op transfer(from: address, to: address, amount: u256) facts { algebra balance[to] delta; } {
    require amount <= balance[from] else InsufficientBalance;
    require balance[to] != 7 else Seven;
    balance[from] -= amount;
    balance[to] += amount;
}
