// gen0 unit test (tests/gen0/run.sh): a revert with three arguments ("node
// revert ERR = SEL (CELL P, P, account)"), as TIP-20's
// InsufficientBalance(current, amount, token): the balance read after the
// op, the amount parameter and the module's address, from the abi's branch
// and from a metered entry's call.

ledger revert3;

state balance: map[address] u256;
state total_supply: u256;

invariant supply_bound: total_supply <= max_u128;
invariant conserve: sum(balance) == total_supply;

op transfer(from: address, to: address, amount: u256) {
    require amount <= balance[from] else InsufficientBalance;
    balance[from] -= amount;
    balance[to] += amount;
}

node account t_acct;
node slot total_supply = 8;
node slot balance = 9;
node abi_group revert3;
node abi transfer = 0xa9059cbb caller from mut;
node entry transfer metered arg amount word;
node revert InsufficientBalance = 0x832f98b5 (balance from, amount, account);
