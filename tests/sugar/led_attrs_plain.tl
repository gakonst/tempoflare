// sugar (tl-ledger): #[facts { .. }], #[rollback], #[cost(N)] and
// #[cost(vector)] before fn: the clauses go after the parameters, on the
// fn's line (a facts error names that line).
ledger sugar_attrs;

state balance: map[address] u256;
state total_supply: u256;
state seen: map[address] bool;

invariant conserve: sum(balance) == total_supply;







op transfer(from: address, to: address, amount: u256) facts { footprint depth 0: balance[from], balance[to]; algebra balance[from] delta window amount; algebra balance[to] delta; cost sload 3, sstore 2, keccak 2; } {
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}


op touch(a: address) cost 3 {
    seen[a] = true;
}



op mark_all(xs: list[address; <= 64], first: address) rollback cost (sload 1 + len(xs), sstore 1 + len(xs), keccak 1 + 2 * len(xs)) {
    seen[first] = true;
    for a in xs {
        require !seen[a] else AlreadySeen;
        seen[a] = true;
    }
}
