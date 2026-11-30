// sugar (tl-ledger): #[facts { .. }], #[rollback], #[cost(N)] and
// #[cost(vector)] before fn: the clauses go after the parameters, on the
// fn's line (a facts error names that line).
ledger sugar_attrs;

state balance: map[address] u256;
state total_supply: u256;
state seen: map[address] bool;

invariant conserve: sum(balance) == total_supply;

#[facts {
    footprint depth 0: balance[from], balance[to];
    // the debit's window is its guard
    algebra balance[from] delta window amount;
    algebra balance[to] delta;
    cost sload 3, sstore 2, keccak 2;
}]
fn transfer(from: address, to: address, amount: u256) {
    require!(amount <= balance[from], InsufficientBalance);
    balance[from] -= amount;
    balance[to] += amount;
}

#[cost(3)]
fn touch(a: address) {
    seen[a] = true;
}

#[rollback]
#[cost(sload 1 + len(xs), sstore 1 + len(xs), keccak 1 + 2 * len(xs))]
fn mark_all(xs: Vec<Address, 64>, first: address) {
    seen[first] = true;
    for a in xs {
        require!(!seen[a], AlreadySeen);
        seen[a] = true;
    }
}
