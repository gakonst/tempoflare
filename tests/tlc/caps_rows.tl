ledger caps;
state balance: map[address] u256;
state allowance: map[address][address] u256;
state total: u256;
invariant conserve: sum(balance) == total;
op transfer_from(spender: address, from: address, to: address, amount: u256) {
    require amount <= allowance[from][spender] else InsufficientAllowance;
    require amount <= balance[from] else InsufficientBalance;
    if allowance[from][spender] != max_u256 {
        allowance[from][spender] -= amount;
    }
    balance[from] -= amount;
    balance[to] += amount;
}
